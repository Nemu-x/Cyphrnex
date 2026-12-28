/** Shared by the tests of the interface. All data is synthetic. */
import type { OpenVault, RecordDraft } from '@cyphrnex/api-client';
import { createFakeAccounts, createFakeVault } from '@cyphrnex/api-client/fake';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { App } from './App.tsx';
import type { Platform } from './platform.ts';

export const SECRET = 'synthetic-value-not-a-secret';
export const PASSWORD = 'synthetic master password';

export function login(title: string, username: string, extra: Partial<RecordDraft> = {}) {
  return {
    kind: 'websiteLogin' as const,
    title,
    urls: [`https://${title.toLowerCase()}.example.com`],
    tags: [],
    favorite: false,
    fields: [
      { name: 'username', concealed: false, value: username },
      { name: 'password', concealed: true, value: SECRET },
    ],
    otps: [],
    notes: '',
    ...extra,
  };
}

export function sampleVault() {
  return createFakeVault([
    login('GitHub', 'dev-team', { favorite: true, tags: ['work'], otps: [{ secret: 'MFRGG' }] }),
    login('Grafana', 'monitor', { notes: 'synthetic-note' }),
  ]);
}

export async function unlock(vault: OpenVault = sampleVault(), platform?: Platform) {
  const user = userEvent.setup();
  render(
    <App accounts={createFakeAccounts(vault, PASSWORD)} {...(platform ? { platform } : {})} />,
  );
  await user.type(await screen.findByLabelText('Email'), 'alice@example.com');
  await user.type(screen.getByLabelText('Master password'), PASSWORD);
  await user.click(screen.getByRole('button', { name: 'Sign in and unlock' }));
  await screen.findByRole('navigation');
  return user;
}

export function titles() {
  return within(screen.getByRole('region', { name: 'Records' }))
    .queryAllByRole('listitem')
    .map((item) => item.querySelector('b')?.textContent);
}

export function button(name: string | RegExp) {
  return screen.getByRole('button', { name });
}
