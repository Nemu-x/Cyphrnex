import { afterEach, describe, expect, it, vi } from 'vitest';
import { accessPage, type PageRequest } from './fill.ts';

const login = { username: 'synthetic-user', password: 'synthetic-secret', code: '123456' };

function access(html: string, request: PageRequest, origin = location.origin) {
  document.body.innerHTML = html;
  const answer = accessPage(origin, request);
  const values = [...document.querySelectorAll('input')].map((input) => input.value);
  return { answer, count: answer?.filled, values };
}
const fill = (html: string, origin?: string) => access(html, { kind: 'fill', login }, origin);
const read = (html: string) => access(html, { kind: 'read' }).answer;

describe('filling in', () => {
  it('fills a usual login form and leaves other inputs alone', () => {
    const { count, values } = fill(`
      <form><input type="search"></form>
      <form><input><input type="password"><input type="checkbox"></form>`);
    expect(count).toBe(2);
    expect(values).toEqual(['', login.username, login.password, 'on']);
  });

  it('refuses when the page is not the expected one', () => {
    const { answer, values } = fill('<input type="password">', 'https://portal.example.test');
    expect(answer).toBeNull();
    expect(values).toEqual(['']);
  });

  it('never fills the current password in as a new one', () => {
    expect(fill('<input type="password" autocomplete="new-password">').count).toBe(0);
  });

  it('never writes the password into a readable input', () => {
    const { values } = fill('<input type="text" name="password"><input type="email">');
    expect(values).toEqual(['', login.username]);
  });

  it('fills in a one-time code', () => {
    expect(fill('<input autocomplete="one-time-code">').values).toEqual([login.code]);
  });

  it.each([
    '<input name="otp">',
    '<input type="tel" id="mfaCode">',
    '<input type="password" name="totp_code">',
    '<input type="number" placeholder="Verification code">',
    '<label>Код из приложения <input></label>',
  ])('recognizes a code that is not marked: %s', (html) => {
    expect(fill(html).values).toEqual([login.code]);
  });

  it.each([
    '<input name="postal_code">',
    '<input name="promoCode">',
    '<input name="countryCode" type="tel">',
    '<input name="hotpink">',
  ])('does not take something else for a code: %s', (html) => {
    expect(fill(html).values).toEqual(['']);
  });

  it('still fills a password whose label mentions one-time codes', () => {
    const html = '<label>Password or one-time code <input type="password" name="pass"></label>';
    expect(fill(html).values).toEqual([login.password]);
  });

  it('spreads a code over single digits', () => {
    const cell = '<input maxlength="1">';
    expect(fill(`<form>${cell.repeat(6)}</form>`).values).toEqual(Array.from(login.code));
    expect(fill(`<form>${cell.repeat(4)}</form>`).values).toEqual(['', '', '', '']);
  });

  it('follows a sign-in in several steps', () => {
    expect(fill('<input type="email" autocomplete="username">').values).toEqual([login.username]);
    expect(fill('<input type="password">').values).toEqual([login.password]);
    expect(fill('<input inputmode="numeric" name="otpCode">').values).toEqual([login.code]);
  });

  it('notifies the page like typing does', () => {
    document.body.innerHTML = '<input type="password">';
    const events: string[] = [];
    document.body.addEventListener('input', () => events.push('input'));
    document.body.addEventListener('change', () => events.push('change'));
    accessPage(location.origin, { kind: 'fill', login });
    expect(events).toEqual(['input', 'change']);
  });
});

describe('pages that are not what they seem', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    Reflect.deleteProperty(Element.prototype, 'checkVisibility');
    vi.restoreAllMocks();
  });

  it('refuses a sandboxed document at the right address', () => {
    vi.stubGlobal('origin', 'null');
    expect(fill('<input type="password">').answer).toBeNull();
  });

  /** jsdom computes no layout, so the test says where things are. */
  function layout() {
    Object.assign(Element.prototype, { checkVisibility: () => true });
    vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (
      this: Element,
    ) {
      const [x, y, width, height] = (this.getAttribute('data-box') ?? '0 0 200 30')
        .split(' ')
        .map(Number);
      return new DOMRect(x, y, width, height);
    });
  }

  it.each([
    ['tiny', '<input type="password" data-box="0 0 1 1">'],
    ['off the page', '<input type="password" data-box="-5000 0 200 30">'],
    ['almost transparent', '<div style="opacity: 0.01"><input type="password"></div>'],
    [
      'cut off by its parent',
      '<div style="overflow: hidden" data-box="0 0 200 0"><input type="password"></div>',
    ],
  ])('leaves an input alone that is %s', (_, html) => {
    layout();
    expect(fill(html).count).toBe(0);
  });

  it('fills in what is further down, or in a dialog', () => {
    layout();
    expect(fill('<input type="password" data-box="0 9000 200 30">').count).toBe(1);
    const dialog = `<div style="overflow: hidden" data-box="0 0 0 0">
      <div style="position: fixed"><input type="password"></div></div>`;
    expect(fill(dialog).count).toBe(1);
  });
});

describe('several inputs that look alike', () => {
  it('leaves payment cards alone', () => {
    const { values } = fill(`<form><input autocomplete="cc-number">
      <input type="password" autocomplete="cc-csc"><input type="password" name="cvv"></form>`);
    expect(values).toEqual(['', '', '']);
  });

  it('leaves a newsletter alone, also without any form', () => {
    const { values } = fill(`<input type="email" name="newsletter">
      <form><input type="email"></form>
      <form><input><input type="password"></form><input type="email">`);
    expect(values).toEqual(['', '', login.username, login.password, '']);
    const without = fill('<input><input type="password"><input type="email" name="newsletter">');
    expect(without.values).toEqual([login.username, login.password, '']);
  });

  it('prefers the form that the person is using', () => {
    const form = '<form><input><input type="password"></form>';
    document.body.innerHTML = form + form;
    document.querySelectorAll('input')[2]?.focus();
    accessPage(location.origin, { kind: 'fill', login });
    const values = [...document.querySelectorAll('input')].map((input) => input.value);
    expect(values).toEqual(['', '', login.username, login.password]);
  });
});

describe('a new password', () => {
  const fillNew = (html: string) => access(html, { kind: 'fillNew', password: 'new' }).values;
  const input = (purpose = '') => `<input type="password" autocomplete="${purpose}">`;

  it('goes into the inputs that ask for it', () => {
    const marked = input('current-password') + input('new-password') + input('new-password');
    expect(fillNew(marked)).toEqual(['', 'new', 'new']);
    expect(fillNew(input() + input())).toEqual(['new', 'new']);
    expect(fillNew(input() + input() + input())).toEqual(['', 'new', 'new']);
    expect(fillNew(input('current-password'))).toEqual(['']);
    expect(fillNew('<input type="text">')).toEqual(['']);
  });

  it('does not replace the current one', () => {
    expect(fillNew('<input type="password" name="oldPassword">' + input())).toEqual(['', 'new']);
    const labelled = '<label>Текущий пароль <input type="password"></label>';
    expect(fillNew(labelled + input())).toEqual(['', 'new']);
    expect(fillNew('<input type="password" value="typed">' + input())).toEqual(['typed', 'new']);
  });

  it('goes into the form for changing it, not into the login', () => {
    const login = `<form>${input()}</form>`;
    expect(fillNew(`${login}<form>${input()}${input()}</form>`)).toEqual(['', 'new', 'new']);
    expect(fillNew(`${login}<form>${input('new-password')}</form>`)).toEqual(['', 'new']);
  });

  it('goes where it is asked for, even if the person was typing in the login', () => {
    document.body.innerHTML = `<form>${input()}</form><form>${input('new-password')}</form>`;
    document.querySelector('input')?.focus();
    accessPage(location.origin, { kind: 'fillNew', password: 'new' });
    const values = [...document.querySelectorAll('input')].map(({ value }) => value);
    expect(values).toEqual(['', 'new']);
  });

  it('can be generated again', () => {
    const filled = '<input type="password" value="first">';
    expect(fillNew(filled + filled)).toEqual(['new', 'new']);
  });
});

describe('reading', () => {
  it('returns what was typed into the form', () => {
    const form = `<form><input value="other"></form>
      <form><input value="alice"><input type="password" value="typed"></form>`;
    expect(read(form)).toEqual({ filled: 0, username: 'alice', password: 'typed' });
  });

  it('finds the username before a password was typed', () => {
    expect(read('<form><input value="alice"><input type="password"></form>')?.username).toBe(
      'alice',
    );
  });

  it('prefers the new password', () => {
    const form = `<input type="password" value="old">
      <input type="password" autocomplete="new-password" value="new">
      <input type="password" value="new">`;
    expect(read(form)?.password).toBe('new');
  });

  it('does not take the current password for the new one', () => {
    const form = `<form><input type="password" autocomplete="current-password" value="old">
      <input type="password" autocomplete="new-password"></form>`;
    expect(read(form)?.password).toBe('');
    const login = '<input type="password" autocomplete="current-password" value="typed">';
    expect(read(login)?.password).toBe('typed');
  });

  it('returns nothing for other pages', () => {
    document.body.innerHTML = '<input type="password" value="typed">';
    expect(accessPage('https://portal.example.test', { kind: 'read' })).toBeNull();
    expect(read('<p>No form</p>')).toEqual({ filled: 0, username: '', password: '' });
  });
});
