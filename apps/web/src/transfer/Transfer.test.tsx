import type { CollectionSummary } from '@cyphrnex/api-client';
import { createFakeVault, fakePersonal, type FakeImport } from '@cyphrnex/api-client/fake';
import { cleanup, screen, waitFor, within } from '@testing-library/react';
import type { UserEvent } from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { button, login, PASSWORD, SECRET, titles, unlock } from '../testing.tsx';

const servers: CollectionSummary = {
  ...fakePersonal,
  id: 'servers',
  organization: 'example',
  name: 'Servers',
};
const readable = { ...servers, id: 'readable', name: 'Readable', writes: false, accepts: false };
const content: FakeImport = {
  folders: [
    { path: [], records: [login('GitHub', 'dev-team'), login('Mail', 'alice')] },
    { path: ['Work', 'Servers'], records: [login('Router', 'root')] },
  ],
  issues: [
    { location: ['Broken'], kind: 'invalidOtp', detail: '', blocking: true },
    { location: ['Mail'], kind: 'history', detail: '2', blocking: false },
  ],
};

beforeEach(() => {
  localStorage.clear();
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

async function open(importFile: FakeImport = content) {
  const vault = createFakeVault([login('GitHub', 'dev-team')], {
    importFile,
    collections: [servers, readable],
    organizations: [
      { id: 'example', name: 'Example', role: 'member', lacking: [], managed: false },
    ] as never,
  });
  const user = await unlock(vault);
  await user.click(button('Import and export'));
  return { vault, user };
}

async function choose(user: UserEvent, name = 'export.json') {
  const file = new File(['synthetic'], name, { type: 'application/json' });
  await user.upload(screen.getByLabelText('Choose file or QR codes'), file);
}

function states() {
  return within(screen.getByRole('list', { name: 'Comparison with your vault' }))
    .getAllByRole('listitem')
    .map((item) => item.querySelector('b')?.textContent);
}

describe('import', () => {
  it('shows what will happen before anything is stored', async () => {
    const { vault, user } = await open();
    await choose(user);
    expect(await screen.findByText('1 record cannot be imported')).toBeTruthy();
    expect(screen.getByText('The authenticator key is not valid.')).toBeTruthy();
    expect(states()).toEqual(['New: 2', 'Already there: 1']);
    expect(vault.records()).toHaveLength(1);
    expect(document.body.innerHTML).not.toContain(SECRET);

    // Shared collections only on request, with a warning, and only writable ones.
    const folder = screen.getByLabelText(/Work \/ Servers/);
    expect(folder).toHaveProperty('value', 'personal');
    expect(within(folder).queryByText(/Readable/)).toBeNull();
    expect(screen.queryByText(/Everyone with access/)).toBeNull();
    await user.selectOptions(folder, 'servers');
    expect(screen.getByText(/Everyone with access to Example \/ Servers/)).toBeTruthy();

    await user.selectOptions(screen.getByLabelText(/Without folder/), 'servers');
    expect(states()).toEqual(['New: 2', 'Similar: 1']);
    await user.click(screen.getByLabelText('Also add similar records'));
    await user.click(button('Import 2 records'));
    expect(await screen.findByText('2 records were imported.')).toBeTruthy();
    expect(screen.getByText(/read back from the server/)).toBeTruthy();
    expect(screen.getByText(/Delete the file/)).toBeTruthy();
    const added = vault.records().filter(({ title }) => title !== 'GitHub');
    expect(added.map(({ collection }) => collection)).toEqual(['servers', 'servers']);

    await user.click(button('Undo: move to the trash'));
    expect(await screen.findByText(/are in the trash/)).toBeTruthy();
    await user.click(button('All items'));
    expect(titles()).toEqual(['GitHub']);
  });

  it('leaves out folders and stores nothing after cancelling', async () => {
    const { vault, user } = await open();
    await choose(user);
    await user.selectOptions(await screen.findByLabelText(/Without folder/), '');
    await user.selectOptions(screen.getByLabelText(/Work/), '');
    expect(states()).toEqual(['Left out: 3']);
    expect(button('Import 0 records')).toHaveProperty('disabled', true);
    await user.click(button('Cancel'));
    expect(button('Choose file or QR codes')).toBeTruthy();
    expect(vault.records()).toHaveLength(1);
  });

  it('says clearly when records are missing afterwards', async () => {
    const { user } = await open({ ...content, lost: ['Mail'] });
    await choose(user);
    await user.click(await screen.findByRole('button', { name: 'Import 2 records' }));
    expect(await screen.findByText('1 record was imported.')).toBeTruthy();
    const alert = screen.getAllByRole('alert').map((element) => element.textContent);
    expect(alert.join()).toContain('1 chosen record is not in the vault');
    expect(screen.queryByText(/read back/)).toBeNull();
  });

  it('asks for the passphrase of an encrypted file', async () => {
    const { user } = await open({ ...content, encrypted: true });
    await choose(user, 'export.age');
    const passphrase = await screen.findByLabelText('Passphrase of the file');
    expect(screen.getByText(/export.age is encrypted/)).toBeTruthy();
    await user.type(passphrase, 'wrong');
    await user.click(button('Open'));
    expect(await screen.findByText(/passphrase is wrong/)).toBeTruthy();
    await user.clear(passphrase);
    await user.type(passphrase, 'right');
    await user.click(button('Open'));
    expect(await screen.findByRole('form', { name: 'Preview' })).toBeTruthy();
  });

  it('erases the content as soon as the page is left', async () => {
    const { vault, user } = await open();
    const close = vi.fn();
    const original = vault.openImport.bind(vault);
    vault.openImport = async (file) => ({ ...(await original(file)), close });
    await choose(user);
    await screen.findByRole('form', { name: 'Preview' });
    expect(close).not.toHaveBeenCalled();
    await user.click(button('Settings'));
    expect(close).toHaveBeenCalledOnce();
  });

  it('explains a missing camera', async () => {
    const { user } = await open();
    await user.click(button('Use the camera'));
    expect(await screen.findByText(/camera cannot be used/)).toBeTruthy();
    expect(button('Continue')).toHaveProperty('disabled', true);
  });
});

describe('export', () => {
  async function fill(user: UserEvent, passphrase: string, repeated: string, password: string) {
    for (const [label, value] of [
      ['Passphrase for the file', passphrase],
      ['Repeat the passphrase', repeated],
      ['Master password', password],
    ] as const) {
      await user.clear(screen.getByLabelText(label));
      await user.click(screen.getByLabelText(label));
      await user.paste(value);
    }
    await user.click(button('Save encrypted file'));
  }

  it('needs the master password and a strong passphrase', async () => {
    const { vault, user } = await open();
    const save = vi.spyOn(vault, 'exportRecords');
    URL.createObjectURL = () => 'blob:synthetic';
    URL.revokeObjectURL = () => undefined;
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);

    await fill(user, 'several random words', 'different', PASSWORD);
    expect(screen.getByText('The two passphrases differ.')).toBeTruthy();
    vault.strength = () => 2;
    await fill(user, 'weak', 'weak', PASSWORD);
    expect(screen.getByText(/passphrase is easy to guess/)).toBeTruthy();
    vault.strength = () => 4;
    await fill(user, 'several random words', 'several random words', 'wrong');
    expect(await screen.findByText(/master password is wrong/)).toBeTruthy();
    expect(save).not.toHaveBeenCalled();

    await user.click(screen.getByLabelText('Example / Readable'));
    await fill(user, 'several random words', 'several random words', PASSWORD);
    expect(await screen.findByText(/handed to the browser/)).toBeTruthy();
    // Only what was chosen, and the personal vault.
    expect(save).toHaveBeenCalledWith(['personal', 'readable'], 'several random words');
    await waitFor(() => {
      expect(screen.getByLabelText('Master password')).toHaveProperty('value', '');
    });
  });
});

describe('files that need care', () => {
  it('erases a file that opens after the page was left', async () => {
    const { vault, user } = await open();
    const close = vi.fn();
    const openImport = vault.openImport.bind(vault);
    let release: (() => void) | undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    vault.openImport = async (file) => {
      await gate;
      return { ...(await openImport(file)), close };
    };
    await choose(user);
    await user.click(button('Settings'));
    release?.();
    await waitFor(() => {
      expect(close).toHaveBeenCalledOnce();
    });
  });

  it('does not ignore a second file', async () => {
    const { vault, user } = await open();
    const openImport = vi.spyOn(vault, 'openImport');
    const files = ['personal.json', 'company.json'].map((name) => new File(['synthetic'], name));
    await user.upload(screen.getByLabelText('Choose file or QR codes'), files);
    expect(await screen.findByText(/one file at a time/)).toBeTruthy();
    expect(openImport).not.toHaveBeenCalled();
  });

  it('says how much an export contains and what is missing', async () => {
    const vault = createFakeVault([login('Mail', 'alice'), login('Bank', 'alice')]);
    const incomplete = { ...vault, rejected: 2, strength: () => 4 as const };
    URL.createObjectURL = () => 'blob:synthetic';
    URL.revokeObjectURL = () => undefined;
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    const user = await unlock(incomplete);
    await user.click(button('Import and export'));
    for (const label of ['Passphrase for the file', 'Repeat the passphrase']) {
      await user.type(screen.getByLabelText(label), 'several random words');
    }
    await user.type(screen.getByLabelText('Master password'), PASSWORD);
    await user.click(button('Save encrypted file'));
    expect(await screen.findByText(/^2 records\./)).toBeTruthy();
    expect(screen.getByText(/2 records could not be verified/)).toBeTruthy();
  });
});

describe('QR code of a record', () => {
  it('appears only after the master password', async () => {
    const vault = createFakeVault([login('GitHub', 'dev', { otps: [{ secret: 'MFRGG' }] })]);
    const user = await unlock(vault);
    await user.click(screen.getByText('GitHub'));
    await user.click(button('Show QR code for another device'));
    await user.type(screen.getByLabelText('Master password'), 'wrong');
    await user.click(button('Show'));
    expect(await screen.findByText(/master password is wrong/)).toBeTruthy();
    expect(screen.queryByRole('img', { name: /QR code of/ })).toBeNull();
    await user.clear(screen.getByLabelText('Master password'));
    await user.type(screen.getByLabelText('Master password'), PASSWORD);
    await user.click(button('Show'));
    expect(await screen.findByRole('img', { name: 'QR code of GitHub' })).toBeTruthy();
    await user.click(button('Hide QR code'));
    expect(screen.queryByRole('img', { name: /QR code of/ })).toBeNull();
  });
});
