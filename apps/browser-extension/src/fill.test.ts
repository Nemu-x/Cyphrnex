import { describe, expect, it } from 'vitest';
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

  it('notifies the page like typing does', () => {
    document.body.innerHTML = '<input type="password">';
    const events: string[] = [];
    document.body.addEventListener('input', () => events.push('input'));
    document.body.addEventListener('change', () => events.push('change'));
    accessPage(location.origin, { kind: 'fill', login });
    expect(events).toEqual(['input', 'change']);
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

  it('returns nothing for other pages', () => {
    document.body.innerHTML = '<input type="password" value="typed">';
    expect(accessPage('https://portal.example.test', { kind: 'read' })).toBeNull();
    expect(read('<p>No form</p>')).toEqual({ filled: 0, username: '', password: '' });
  });
});
