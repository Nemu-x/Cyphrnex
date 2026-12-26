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
  // The tab may have navigated since the person decided.
  if (location.origin !== origin) return null;

  const inputs = [...document.querySelectorAll('input')].filter((input) => {
    if (input.disabled || input.readOnly) return false;
    if (typeof input.checkVisibility !== 'function') return true;
    // Pages can hide inputs to collect values that nobody sees being filled in.
    const { width, height } = input.getBoundingClientRect();
    const visible = input.checkVisibility({ opacityProperty: true, visibilityProperty: true });
    return visible && width > 8 && height > 8;
  });
  const purpose = (input: HTMLInputElement) => input.autocomplete.toLowerCase().split(/\s+/);
  const isNew = (input: HTMLInputElement) => purpose(input).includes('new-password');

  const code = inputs.find((input) => purpose(input).includes('one-time-code'));
  const passwords = inputs.filter((input) => input.type === 'password' && input !== code);
  const answer: PageAnswer = { filled: 0, username: '', password: '' };
  function set(input: HTMLInputElement | undefined, value: string) {
    if (!input || !value) return;
    input.focus();
    input.value = value;
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
    answer.filled += 1;
  }

  if (request.kind === 'fillNew') {
    const marked = passwords.filter(isNew);
    const unmarked = passwords.filter((input) => !purpose(input).includes('current-password'));
    // Three without any mark are usually the current one, the new one and its repetition.
    const targets = marked.length > 0 ? marked : unmarked.slice(unmarked.length > 2 ? 1 : 0);
    for (const input of targets) set(input, request.password);
    return answer;
  }

  const password =
    request.kind === 'read'
      ? // A page for changing the password contains both. The new one counts.
        (passwords.find((input) => isNew(input) && input.value) ??
        passwords.filter((input) => input.value).at(-1) ??
        // Nothing typed yet: a new one may follow from the generator.
        passwords[0])
      : passwords.find((input) => !isNew(input));
  const names = inputs.filter(
    (input) => ['text', 'email', 'tel'].includes(input.type) && input !== code,
  );
  const marked = names.find(
    (input) =>
      (!password || input.form === password.form) &&
      (input.type === 'email' || purpose(input).some((p) => p === 'username' || p === 'email')),
  );
  // Otherwise the last text input before the password is the best guess.
  const username =
    marked ??
    (password &&
      names
        .slice(0)
        .reverse()
        .find(
          (input) =>
            input.form === password.form &&
            input.compareDocumentPosition(password) & Node.DOCUMENT_POSITION_FOLLOWING,
        ));

  if (request.kind === 'read') {
    return { filled: 0, username: username?.value ?? '', password: password?.value ?? '' };
  }
  set(username, request.login.username);
  set(password, request.login.password);
  set(code, request.login.code);
  return answer;
}
