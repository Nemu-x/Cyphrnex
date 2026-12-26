export interface Login {
  username: string;
  password: string;
  code: string;
}

/**
 * Runs inside the page, so it must not use anything defined outside of itself.
 * Returns the number of filled inputs, or null if the page is not the expected one.
 */
export function fillPage(origin: string, login: Login): number | null {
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

  const code = inputs.find((input) => purpose(input).includes('one-time-code'));
  const password = inputs.find(
    (input) =>
      input.type === 'password' && input !== code && !purpose(input).includes('new-password'),
  );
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

  let filled = 0;
  function set(input: HTMLInputElement | undefined, value: string) {
    if (!input || !value) return;
    input.focus();
    input.value = value;
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
    filled += 1;
  }
  set(username, login.username);
  set(password, login.password);
  set(code, login.code);
  return filled;
}
