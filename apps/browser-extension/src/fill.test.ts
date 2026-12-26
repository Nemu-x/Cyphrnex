import { expect, it } from 'vitest';
import { fillPage } from './fill.ts';

const login = { username: 'synthetic-user', password: 'synthetic-secret', code: '123456' };

function fill(html: string, origin = location.origin) {
  document.body.innerHTML = html;
  const count = fillPage(origin, login);
  const values = [...document.querySelectorAll('input')].map((input) => input.value);
  return { count, values };
}

it('fills a usual login form and leaves other inputs alone', () => {
  const { count, values } = fill(`
    <form><input type="search"></form>
    <form><input><input type="password"><input type="checkbox"></form>`);
  expect(count).toBe(2);
  expect(values).toEqual(['', login.username, login.password, 'on']);
});

it('refuses when the page is not the expected one', () => {
  const { count, values } = fill('<input type="password">', 'https://portal.example.test');
  expect(count).toBeNull();
  expect(values).toEqual(['']);
});

it('never fills the current password in as a new one', () => {
  const { count } = fill('<input type="password" autocomplete="new-password">');
  expect(count).toBe(0);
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
  fillPage(location.origin, login);
  expect(events).toEqual(['input', 'change']);
});
