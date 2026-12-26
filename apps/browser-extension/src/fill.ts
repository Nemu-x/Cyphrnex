export interface Login {
  username: string;
  password: string;
  code: string;
}

/** What to do on a page. Always after a click of the person. */
export type PageRequest =
  | { kind: 'fill'; login: Login }
  /** Fills a password into the inputs for a new one. */
  | { kind: 'fillNew'; password: string }
  /** Reads what the person typed, to save it. */
  | { kind: 'read' };

export interface PageAnswer {
  /** Number of filled inputs. */
  filled: number;
  username: string;
  password: string;
}

/**
 * Runs inside the page, so it must not use anything defined outside of itself.
 * Returns null if the page is not the expected one.
 */
export function accessPage(origin: string, request: PageRequest): PageAnswer | null {
  // The tab may have navigated since the person decided. A sandboxed document has the
  // address of the website, but is not trusted by it: its own origin is `null`.
  if (location.origin !== origin || window.origin !== origin) return null;

  const purpose = (input: HTMLInputElement) => input.autocomplete.toLowerCase().split(/\s+/);

  /**
   * Pages can hide inputs to collect values that nobody sees being filled in. This finds the
   * usual ways, not all of them: only the right origin protects against a hostile page.
   */
  function isVisible(input: HTMLInputElement): boolean {
    if (typeof input.checkVisibility !== 'function') return true;
    if (!input.checkVisibility({ opacityProperty: true, visibilityProperty: true })) return false;
    const box = input.getBoundingClientRect();
    if (box.width <= 8 || box.height <= 8) return false;
    // Outside of what scrolling can reach.
    if (box.right + scrollX <= 0 || box.bottom + scrollY <= 0) return false;
    let opacity = 1;
    let clips = true;
    for (let node: Element | null = input; node; node = node.parentElement) {
      const style = getComputedStyle(node);
      opacity *= Number(style.opacity || '1');
      const cuts = clips && node !== input && /hidden|clip/.test(style.overflow);
      // Such a box, for example a dialog, does not end where its parents end.
      if (style.position === 'fixed') clips = false;
      // These two only stop the page from scrolling.
      if (!cuts || node === document.body || node === document.documentElement) continue;
      const frame = node.getBoundingClientRect();
      const width = Math.min(box.right, frame.right) - Math.max(box.left, frame.left);
      const height = Math.min(box.bottom, frame.bottom) - Math.max(box.top, frame.top);
      if (width <= 8 || height <= 8) return false;
    }
    return opacity > 0.1;
  }

  const inputs = [...document.querySelectorAll('input')].filter(
    (input) =>
      !input.disabled &&
      !input.readOnly &&
      !purpose(input).some((p) => p.startsWith('cc-')) &&
      isVisible(input),
  );

  /** What a page calls an input, where it does not use the standard names. */
  const names = (input: HTMLInputElement) =>
    [input.name, input.id, input.placeholder, input.ariaLabel]
      .concat([...(input.labels ?? [])].map((label) => label.textContent))
      .join(' ')
      .toLowerCase();
  /** An input for a one-time code that is not marked as one. */
  function looksLikeCode(input: HTMLInputElement): boolean {
    const isConcealed = input.type === 'password';
    if (!isConcealed && !['text', 'tel', 'number'].includes(input.type)) return false;
    // A label of a password may mention codes as an alternative.
    const text = isConcealed
      ? `${input.name} ${input.id}`
      : [input.name, input.id, input.placeholder, input.ariaLabel]
          .concat([...(input.labels ?? [])].map((label) => label.textContent))
          .join(' ');
    const words = text
      .replace(/([a-z\d])([A-Z])/g, '$1 $2')
      .replace(/[^\p{L}\p{N}]+/gu, ' ')
      .toLowerCase();
    return (
      /\b(otp|totp|mfa|2fa|two factor|one time|(auth|authentication|authenticator|verification) code)\b/.test(
        words,
      ) || /одноразов|код (подтверждения|проверки|аутентификации|из приложения)/.test(words)
    );
  }
  const isCode = (input: HTMLInputElement) =>
    purpose(input).includes('one-time-code') || looksLikeCode(input);
  const isPassword = (input: HTMLInputElement) =>
    input.type === 'password' && !isCode(input) && !/cvv|cvc|csc/.test(names(input));
  const isNew = (input: HTMLInputElement) => purpose(input).includes('new-password');
  const isCurrent = (input: HTMLInputElement) =>
    purpose(input).includes('current-password') ||
    (!isNew(input) && /\bold|current|existing|текущ|стар|прежн/.test(names(input)));

  // Everything concerns one form: a page can have several, for signing in, for changing the
  // password and for a newsletter.
  const forms = [...new Set(inputs.map((input) => input.form))].map((form) => {
    const own = inputs.filter((input) => input.form === form);
    return { form, own, passwords: own.filter(isPassword) };
  });
  type Form = (typeof forms)[number];

  /** The inputs for a new password. */
  function targets({ passwords }: Form): HTMLInputElement[] {
    const marked = passwords.filter(isNew);
    if (marked.length > 0) return marked;
    const candidates = passwords.filter((input) => !isCurrent(input));
    // Three without any mark are usually the current one, the new one and its repetition.
    if (candidates.length > 2) return candidates.slice(1);
    // Somebody typed the current one already.
    const empty = candidates.filter((input) => !input.value);
    return empty.length > 0 ? empty : candidates;
  }
  const current = ({ passwords }: Form) =>
    passwords.find((input) => purpose(input).includes('current-password')) ??
    passwords.find((input) => !isNew(input));

  /** How well a form suits the request. Zero: not at all. */
  function suits(form: Form): number {
    const { own, passwords } = form;
    if (request.kind === 'fillNew') {
      const count = targets(form).length;
      if (count === 0) return 0;
      return passwords.some(isNew) ? 3 : passwords.length > 1 ? 2 : 1;
    }
    if (request.kind === 'read' && passwords.some((input) => input.value)) return 5;
    if (current(form)) return passwords.length === 1 ? 4 : 3;
    if (own.some(isCode) || cells(form).length > 0) return 2;
    // A page that asks for the username first, or for a new account.
    const asks = own.some((input) => purpose(input).includes('username'));
    if (asks || (request.kind === 'read' && passwords.length > 0)) return 2;
    return own.some((input) => input.type === 'email') ? 1 : 0;
  }
  const focused = document.activeElement;
  // An input that asks for a new password says more than where the person was typing.
  const weight = request.kind === 'fillNew' ? 0.5 : 10;
  const chosen = forms
    .map((form) => ({ form, rank: suits(form) }))
    .filter(({ rank }) => rank > 0)
    .map(({ form, rank }) => ({
      form,
      // Where the person is typing. Not for inputs outside of any form, they say little.
      rank: rank + (form.form && form.own.some((input) => input === focused) ? weight : 0),
    }))
    .reduce<{ form: Form; rank: number } | null>(
      (best, next) => (best && best.rank >= next.rank ? best : next),
      null,
    )?.form;

  /** Some pages have an input of its own for every digit. */
  function cells({ own }: Form): HTMLInputElement[] {
    const single = own.filter(
      (input) =>
        input.maxLength === 1 && ['text', 'tel', 'number', 'password'].includes(input.type),
    );
    const length = request.kind === 'fill' ? request.login.code.length : 0;
    return length > 0 && single.length === length ? single : [];
  }

  const answer: PageAnswer = { filled: 0, username: '', password: '' };
  if (!chosen) return answer;

  function set(input: HTMLInputElement | undefined, value: string) {
    if (!input || !value) return;
    input.focus();
    input.value = value;
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
    answer.filled += 1;
  }

  if (request.kind === 'fillNew') {
    for (const input of targets(chosen)) set(input, request.password);
    return answer;
  }

  const { own, passwords } = chosen;
  const digits = cells(chosen);
  if (request.kind === 'fill' && digits.length > 0) {
    // Such a page asks for nothing else. The cells must not be taken for a username.
    digits.forEach((input, index) => {
      set(input, request.login.code[index] ?? '');
    });
    return answer;
  }
  let password: HTMLInputElement | undefined;
  if (request.kind === 'fill') {
    password = current(chosen);
  } else {
    // Where a new password is asked for, the current one is not what has to be saved.
    const changes = passwords.some(isNew) || passwords.length > 1;
    const wanted = changes ? passwords.filter((input) => !isCurrent(input)) : passwords;
    const typed = wanted.filter((input) => input.value);
    // Nothing typed yet: a new one may follow from the generator.
    password = typed.find(isNew) ?? typed.at(-1) ?? wanted[0];
  }

  const texts = own.filter(
    (input) => ['text', 'email', 'tel'].includes(input.type) && !isCode(input),
  );
  const anchor = password ?? passwords[0];
  // The last one before the password, so that a search or a newsletter does not count.
  const before = anchor
    ? texts
        .filter((input) => input.compareDocumentPosition(anchor) & Node.DOCUMENT_POSITION_FOLLOWING)
        .reverse()
    : texts;
  const username =
    before.find((input) => purpose(input).includes('username')) ??
    before.find((input) => input.type === 'email' || purpose(input).includes('email')) ??
    (anchor ? before[0] : undefined);

  if (request.kind === 'read') {
    return { filled: 0, username: username?.value ?? '', password: password?.value ?? '' };
  }
  set(username, request.login.username);
  set(password, request.login.password);
  set(own.find(isCode), request.login.code);
  return answer;
}
