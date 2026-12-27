import { clearMocks, mockIPC } from '@tauri-apps/api/mocks';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { copy, saveFile, transport } from './bridge.ts';
import { DesktopApp } from './DesktopApp.tsx';

const SERVER = 'https://vault.example.test';
const initial = {
  server: null,
  version: '0.0.0',
  closeToTray: false,
  lockWhenHidden: false,
  lockWithSystem: true,
  canLockWithSystem: true,
};

let calls: [string, unknown][];
let answers: Record<string, (input: unknown) => unknown>;

beforeEach(() => {
  calls = [];
  answers = {};
  mockIPC((command, input) => {
    calls.push([command, input]);
    return answers[command]?.(input);
  });
});
afterEach(() => {
  cleanup();
  clearMocks();
  localStorage.clear();
});

describe('choosing a server', () => {
  it('explains why an address cannot be used', async () => {
    const user = userEvent.setup();
    render(<DesktopApp initial={initial} />);
    const field = screen.getByLabelText('Server address');
    for (const [reason, text] of [
      ['certificate', /certificate/i],
      ['serverInvalid', /https:\/\//],
      ['something new', /No Cyphrnex server answers/],
    ] as const) {
      // eslint-disable-next-line @typescript-eslint/prefer-promise-reject-errors
      answers.connect = () => Promise.reject(reason);
      await user.clear(field);
      await user.type(field, 'vault.example.test');
      await user.click(screen.getByRole('button', { name: 'Connect' }));
      expect(await screen.findByText(text, { selector: '[role=alert]' })).toBeTruthy();
    }
    expect(screen.queryByLabelText('Email')).toBeNull();
  });

  it('shows the server before the password is typed, and allows another one', async () => {
    const user = userEvent.setup();
    answers.request = () => ({ status: 503, body: '', token: null });
    render(<DesktopApp initial={{ ...initial, server: SERVER }} />);
    expect(await screen.findByLabelText('Master password')).toBeTruthy();
    expect(document.body.textContent).toContain(SERVER);
    await user.click(screen.getByRole('button', { name: /another server|change/i }));
    expect(screen.getByLabelText('Server address')).toHaveProperty('value', SERVER);
  });
});

describe('the connection to the program', () => {
  it('hands over the path and known headers only', async () => {
    answers.request = () => ({ status: 200, body: '{"a":1}', token: 'next' });
    const response = await transport(`${SERVER}/api/vault?x=1`, {
      method: 'POST',
      body: '{}',
      headers: {
        authorization: 'Bearer synthetic',
        'x-cyphrnex-account': 'account',
        'x-other': 'x',
      },
    });
    expect(calls).toEqual([
      [
        'request',
        {
          request: {
            server: SERVER,
            method: 'POST',
            path: '/api/vault?x=1',
            body: '{}',
            token: 'synthetic',
            account: 'account',
          },
        },
      ],
    ]);
    expect(await response.json()).toEqual({ a: 1 });
    expect(response.headers.get('x-cyphrnex-token')).toBe('next');
  });

  it('accepts answers without a body', async () => {
    answers.request = () => ({ status: 204, body: '', token: null });
    expect((await transport(`${SERVER}/api/x`, {})).status).toBe(204);
  });

  it('copies through the program and reports files that were not saved', async () => {
    await copy('value', 30);
    expect(calls).toEqual([['copy', { value: 'value', seconds: 30 }]]);
    answers.save_file = () => false;
    expect(await saveFile('a.csv', 'text/csv', 'x')).toBe(false);
    answers.save_file = () => Promise.reject(new Error('notSaved'));
    await expect(saveFile('a.csv', 'text/csv', 'x')).rejects.toMatchObject({
      code: 'fileNotSaved',
    });
  });
});
