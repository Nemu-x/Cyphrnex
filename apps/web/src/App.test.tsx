import { CodedError, type Administration } from '@cyphrnex/api-client';
import {
  createFakeAccounts,
  createFakeVault,
  fakeBackupCodes,
  fakeCode,
  fakeConnectionCode,
  fakePolicies,
  fakeRecoveryCode,
} from '@cyphrnex/api-client/fake';
import { act, cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import axe from 'axe-core';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from './App.tsx';
import { button, login, PASSWORD, sampleVault, SECRET, titles, unlock } from './testing.tsx';

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
});
afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('account', () => {
  it('explains a wrong password and keeps the vault closed', async () => {
    const user = userEvent.setup();
    render(<App accounts={createFakeAccounts(sampleVault(), PASSWORD)} />);
    await user.type(await screen.findByLabelText('Email'), 'alice@example.com');
    await user.type(screen.getByLabelText('Master password'), 'wrong');
    await user.click(button('Sign in and unlock'));
    expect((await screen.findByRole('alert')).textContent).toContain('is wrong');
    expect(screen.queryByRole('navigation')).toBeNull();
  });

  it('creates an account only after the recovery code was saved', async () => {
    const user = userEvent.setup();
    const accounts = createFakeAccounts(createFakeVault(), 'unused');
    render(<App accounts={accounts} />);
    await user.click(await screen.findByRole('button', { name: 'I have an invitation' }));
    await user.type(screen.getByLabelText('Email'), 'alice@example.com');
    await user.type(screen.getByLabelText('Invitation code'), 'code');
    await user.type(screen.getByLabelText('Master password'), PASSWORD);
    await user.type(screen.getByLabelText('Repeat the master password'), 'different');
    await user.click(button('Create account'));
    expect(screen.getByRole('alert').textContent).toBe('The two passwords differ.');

    await user.clear(screen.getByLabelText('Repeat the master password'));
    await user.type(screen.getByLabelText('Repeat the master password'), PASSWORD);
    await user.click(button('Create account'));
    expect(await screen.findByText(fakeRecoveryCode)).toBeTruthy();

    const check = screen.getByLabelText(/last five characters/);
    await user.type(check, 'WRONG');
    await user.click(button('I saved the code'));
    expect(screen.getByRole('alert').textContent).toContain('not the last five');
    await expect(accounts.signIn('', PASSWORD)).rejects.toBeInstanceOf(CodedError);

    await user.clear(check);
    await user.type(check, 'hhhhh');
    await user.click(button('I saved the code'));
    expect(await screen.findByText(/account was created/)).toBeTruthy();
    expect(document.body.innerHTML).not.toContain(fakeRecoveryCode);
    await user.type(screen.getByLabelText('Master password'), PASSWORD);
    await user.click(button('Sign in and unlock'));
    expect(await screen.findByText(/Add the first record/)).toBeTruthy();
  });

  it('locks on request and after ten minutes without input', async () => {
    const user = await unlock();
    await user.click(button('Lock'));
    expect(document.body.innerHTML).not.toContain('GitHub');
    // The session stays, so nothing but the master password is needed.
    expect(screen.queryByLabelText('Email')).toBeNull();
    await user.type(screen.getByLabelText('Master password'), 'wrong');
    await user.click(button('Unlock'));
    expect((await screen.findByRole('alert')).textContent).toContain('is wrong');
    await user.clear(screen.getByLabelText('Master password'));
    await user.type(screen.getByLabelText('Master password'), PASSWORD);
    await user.click(button('Unlock'));
    expect(await screen.findByRole('navigation')).toBeTruthy();
    cleanup();

    vi.useFakeTimers({ toFake: ['Date', 'setInterval', 'clearInterval'] });
    await unlock();
    act(() => {
      vi.advanceTimersByTime(9 * 60_000);
    });
    expect(screen.getByRole('navigation')).toBeTruthy();
    act(() => {
      vi.advanceTimersByTime(70_000);
    });
    expect(screen.queryByRole('navigation')).toBeNull();
    expect(button('Unlock')).toBeTruthy();
  });

  it('asks only for the master password after the page was loaded again', async () => {
    const user = userEvent.setup();
    const options = { resumed: true, secondFactor: true };
    render(<App accounts={createFakeAccounts(sampleVault(), PASSWORD, options)} />);
    expect(await screen.findByText('alice@example.com')).toBeTruthy();
    expect(document.body.innerHTML).not.toContain('GitHub');
    await user.type(screen.getByLabelText('Master password'), PASSWORD);
    await user.click(button('Unlock'));
    expect(await screen.findByRole('navigation')).toBeTruthy();
    cleanup();

    // The session ended meanwhile.
    render(<App accounts={createFakeAccounts(sampleVault(), PASSWORD, options)} />);
    await user.type(await screen.findByLabelText('Master password'), 'expired');
    await user.click(button('Unlock'));
    expect(await screen.findByText(/session has ended/)).toBeTruthy();
    expect(screen.getByLabelText('Email')).toBeTruthy();
    cleanup();

    // Somebody else can sign in.
    render(<App accounts={createFakeAccounts(sampleVault(), PASSWORD, options)} />);
    await user.click(await screen.findByRole('button', { name: 'Sign out' }));
    expect(screen.getByLabelText('Email')).toBeTruthy();
  });

  it('opens with a passkey, which also confirms changes', async () => {
    const vault = sampleVault();
    await vault.security.confirm(PASSWORD);
    await vault.security.addPasskey('Laptop');
    const user = userEvent.setup();
    render(<App accounts={createFakeAccounts(vault, PASSWORD, { resumed: true })} />);
    await user.click(await screen.findByRole('button', { name: 'Unlock with a passkey' }));
    expect(await screen.findByRole('navigation')).toBeTruthy();

    const renew = vi
      .spyOn(vault.security, 'renewBackupCodes')
      .mockRejectedValueOnce(new CodedError('confirmationRequired'));
    const confirm = vi.spyOn(vault.security, 'confirmWithPasskey');
    await user.click(button('Settings'));
    expect(await screen.findByText(/Only one passkey opens your vault/)).toBeTruthy();
    expect(screen.getByText(/Passkey, opens the vault/)).toBeTruthy();
    await user.click(button('Create new codes'));
    await user.click(await screen.findByRole('button', { name: 'Use a passkey instead' }));
    expect(await screen.findByRole('heading', { name: 'Backup codes' })).toBeTruthy();
    expect(confirm).toHaveBeenCalledOnce();
    expect(renew).toHaveBeenCalledTimes(2);
  });

  it('leads to the sign-in if the server cannot say whether there is a session', async () => {
    const accounts = createFakeAccounts(sampleVault(), PASSWORD);
    accounts.resume = () => Promise.reject(new CodedError('network'));
    render(<App accounts={accounts} />);
    expect(await screen.findByLabelText('Email')).toBeTruthy();
  });
});

describe('company account', () => {
  const company = {
    provider: 'Example Ltd',
    email: 'alice@example.com',
    registered: true,
    registers: false,
    passkey: false,
  };
  function open(hash: string, changes: Partial<typeof company> | null) {
    window.history.replaceState(null, '', `/${hash}`);
    const accounts = createFakeAccounts(sampleVault(), PASSWORD, {
      company: { ...company, ...changes },
    });
    if (!changes) accounts.provenIdentity = () => Promise.reject(new Error('attemptExpired'));
    render(<App accounts={accounts} />);
    return accounts;
  }

  it('is the first step if the server requires it', async () => {
    const user = userEvent.setup();
    open('', {});
    expect(await screen.findByText(/sign in here with your company account/)).toBeTruthy();
    expect(screen.queryByLabelText('Master password')).toBeNull();
    await user.click(button('Continue with Example Ltd'));
    expect((await screen.findByRole('alert')).textContent).toContain('identity provider');
  });

  it('leaves administrators a way with their local account', async () => {
    const user = userEvent.setup();
    open('', {});
    await user.click(await screen.findByRole('button', { name: 'Sign in as administrator' }));
    expect(screen.getByRole('heading', { name: 'Sign in as administrator' })).toBeTruthy();
    expect(screen.queryByRole('button', { name: /Continue with/ })).toBeNull();
    await user.click(button('Sign in with the company account'));
    expect(screen.queryByLabelText('Master password')).toBeNull();
    await user.click(button('Sign in as administrator'));
    await user.type(screen.getByLabelText('Email'), 'alice@example.com');
    await user.type(screen.getByLabelText('Master password'), PASSWORD);
    await user.click(button('Sign in and unlock'));
    expect(await screen.findByRole('navigation')).toBeTruthy();
  });

  it('says why somebody else cannot use the way of administrators', async () => {
    const user = userEvent.setup();
    const accounts = open('', {});
    accounts.signIn = () => Promise.reject(new CodedError('companySignInRequired'));
    await user.click(await screen.findByRole('button', { name: 'Sign in as administrator' }));
    await user.type(screen.getByLabelText('Email'), 'bob@example.com');
    await user.type(screen.getByLabelText('Master password'), PASSWORD);
    await user.click(button('Sign in and unlock'));
    expect((await screen.findByRole('alert')).textContent).toContain('also needs your company');
  });

  it('still needs the master password afterwards', async () => {
    const user = userEvent.setup();
    open('#company=done', {});
    expect(await screen.findByText(/confirmed you as alice@example.com/)).toBeTruthy();
    expect(window.location.hash).toBe('');
    expect(screen.queryByRole('button', { name: /Continue with/ })).toBeNull();
    await user.type(screen.getByLabelText('Master password'), PASSWORD);
    await user.click(button('Sign in and unlock'));
    expect(await screen.findByRole('navigation')).toBeTruthy();
  });

  it('opens the vault with a passkey instead, and keeps the master password as another way', async () => {
    const user = userEvent.setup();
    const accounts = open('#company=done', { passkey: true });
    const usual = accounts.signInWithPasskey.bind(accounts);
    accounts.signInWithPasskey = () => Promise.reject(new CodedError('passkeyCannotOpen'));
    await user.click(await screen.findByRole('button', { name: 'Open the vault with a passkey' }));
    expect((await screen.findByRole('alert')).textContent).toContain('Use your master password');
    expect(screen.getByLabelText('Master password')).toBeTruthy();
    accounts.signInWithPasskey = usual;
    await user.click(button('Open the vault with a passkey'));
    expect(await screen.findByRole('navigation')).toBeTruthy();
  });

  it('offers no passkey to somebody without an account', async () => {
    open('#company=done', { registered: false, passkey: true });
    expect(await screen.findByText(/there is no account/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /passkey/ })).toBeNull();
  });

  it('allows to register without a code only if the server says so', async () => {
    open('#company=done', { registered: false, registers: true });
    expect(await screen.findByText(/create your account now/)).toBeTruthy();
    expect(screen.queryByLabelText('Invitation code')).toBeNull();
    expect(screen.getByLabelText('Email')).toHaveProperty('readOnly', true);
    cleanup();
    open('#company=done', { registered: false, registers: false });
    expect(await screen.findByText(/Ask an administrator for an invitation/)).toBeTruthy();
  });

  it('asks for the password of a directory on a page of its own', async () => {
    const user = userEvent.setup();
    const accounts = createFakeAccounts(sampleVault(), PASSWORD, { company, directory: true });
    render(<App accounts={accounts} />);
    await user.click(await screen.findByRole('button', { name: 'Continue with Example Ltd' }));
    expect(screen.queryByLabelText('Master password')).toBeNull();
    await user.type(screen.getByLabelText(/user name/), 'alice');
    await user.type(screen.getByLabelText('Password of the company account'), 'wrong');
    await user.click(button('Continue'));
    expect((await screen.findByRole('alert')).textContent).toContain('may not be used here');
    await user.clear(screen.getByLabelText('Password of the company account'));
    await user.type(screen.getByLabelText('Password of the company account'), fakeCode);
    await user.click(button('Continue'));
    expect(await screen.findByText(/confirmed you as alice@example.com/)).toBeTruthy();
    expect(screen.getByLabelText('Master password')).toHaveProperty('value', '');
  });

  it('explains a failure', async () => {
    open('#company=failed', null);
    expect(await screen.findByText(/did not work/)).toBeTruthy();
  });
});

describe('second factor', () => {
  it('is asked for after the password', async () => {
    const user = userEvent.setup();
    render(<App accounts={createFakeAccounts(sampleVault(), PASSWORD, { secondFactor: true })} />);
    await user.type(await screen.findByLabelText('Email'), 'alice@example.com');
    await user.type(screen.getByLabelText('Master password'), PASSWORD);
    await user.click(button('Sign in and unlock'));
    const code = await screen.findByLabelText('Code from your authenticator app');
    expect(screen.queryByRole('navigation')).toBeNull();
    await user.type(code, '000000');
    await user.click(button('Continue'));
    expect((await screen.findByRole('alert')).textContent).toContain('code is wrong');
    await user.clear(code);
    await user.type(code, fakeCode);
    await user.click(button('Continue'));
    await screen.findByRole('navigation');
    expect(titles()).toHaveLength(2);
  });

  it('has to be set up first if the server requires it', async () => {
    const user = userEvent.setup();
    const vault = createFakeVault([login('GitHub', 'dev-team')], { enrolmentRequired: true });
    render(<App accounts={createFakeAccounts(vault, PASSWORD)} />);
    await user.type(await screen.findByLabelText('Email'), 'alice@example.com');
    await user.type(screen.getByLabelText('Master password'), PASSWORD);
    await user.click(button('Sign in and unlock'));
    await screen.findByRole('heading', { name: 'Set up a second factor' });
    await user.click(await screen.findByRole('button', { name: 'Set up' }));

    // The server wants the master password again, then the same step continues.
    await user.type(await screen.findByLabelText('Master password'), 'wrong');
    await user.click(button('Confirm it is you'));
    expect((await screen.findByText(/master password is wrong/)).textContent).toBeTruthy();
    await user.clear(screen.getByLabelText('Master password'));
    await user.type(screen.getByLabelText('Master password'), PASSWORD);
    await user.click(button('Confirm it is you'));
    await user.type(await screen.findByLabelText('Code shown by the app'), fakeCode);
    await user.click(button('Activate'));
    for (const code of fakeBackupCodes) expect(await screen.findByText(code)).toBeTruthy();
    expect(screen.queryByRole('navigation')).toBeNull();
    await user.click(button('I saved the codes'));
    await screen.findByRole('navigation');
    expect(document.body.innerHTML).not.toContain(fakeBackupCodes[0]);
  });
});

describe('security settings', () => {
  it('lists sessions and ends others', async () => {
    const user = await unlock();
    await user.click(button('Settings'));
    expect(await screen.findByText(/Firefox, Windows · this session/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Sign out: Firefox, Windows' })).toBeNull();
    await user.click(button('Sign out: Chrome, Android'));
    await waitFor(() => {
      expect(screen.queryByText('Chrome, Android')).toBeNull();
    });
  });

  it('changes the master password and renews the recovery code', async () => {
    const vault = sampleVault();
    const change = vi.spyOn(vault.security, 'changePassword');
    const user = await unlock(vault);
    await user.click(button('Settings'));
    await user.type(await screen.findByLabelText('Current master password'), PASSWORD);
    await user.type(screen.getByLabelText('New master password'), 'short');
    await user.type(screen.getByLabelText('Repeat the master password'), 'short');
    await user.click(button('Change master password'));
    expect(screen.getByText('The master password is too short.')).toBeTruthy();
    expect(change).not.toHaveBeenCalled();
    for (const label of ['New master password', 'Repeat the master password']) {
      await user.clear(screen.getByLabelText(label));
      await user.type(screen.getByLabelText(label), 'another synthetic password');
    }
    await user.click(button('Change master password'));
    expect(await screen.findByText('The master password was changed.')).toBeTruthy();
    expect(change).toHaveBeenCalledWith('another synthetic password');

    await user.click(button('Create a new recovery code'));
    await user.type(screen.getByLabelText(/last five characters/), 'hhhhh');
    await user.click(button('I saved the code'));
    expect(await screen.findByText('The new recovery code is active.')).toBeTruthy();
    expect(document.body.innerHTML).not.toContain(fakeRecoveryCode);
  });

  it('replaces the keys together with the password only after the code is saved', async () => {
    const vault = sampleVault();
    const confirm = vi.fn(() => Promise.resolve());
    const change = vi
      .spyOn(vault.security, 'changePasswordAndKeys')
      .mockResolvedValue({ code: fakeRecoveryCode, confirm });
    const user = await unlock(vault);
    await user.click(button('Settings'));
    await user.type(await screen.findByLabelText('Current master password'), PASSWORD);
    for (const label of ['New master password', 'Repeat the master password']) {
      await user.type(screen.getByLabelText(label), 'another synthetic password');
    }
    await user.click(screen.getByRole('checkbox', { name: /replace the keys/ }));
    await user.click(button('Change master password'));
    expect(await screen.findByText(/Nothing has changed yet/)).toBeTruthy();
    expect(change).toHaveBeenCalledWith('another synthetic password');
    expect(confirm).not.toHaveBeenCalled();
    await user.type(screen.getByLabelText(/last five characters/), 'hhhhh');
    await user.click(button('I saved the code'));
    // The session is over, so the vault locks.
    expect(await screen.findByRole('button', { name: 'Sign in and unlock' })).toBeTruthy();
    expect(confirm).toHaveBeenCalledTimes(1);
  });

  it('shows a code for the extension only after the master password', async () => {
    const user = await unlock();
    await user.click(button('Settings'));
    await user.click(button('Create code'));
    expect(screen.queryByText(fakeConnectionCode)).toBeNull();
    const form = await screen.findByRole('form', { name: 'Confirm it is you' });
    await user.type(within(form).getByLabelText('Master password'), PASSWORD);
    await user.click(within(form).getByRole('button', { name: 'Confirm it is you' }));
    expect(await screen.findByText(fakeConnectionCode)).toBeTruthy();
  });

  it('deletes only disabled accounts, after a question', async () => {
    const administration = fakeAdministration();
    const user = await unlock(createFakeVault([], { administration }));
    await user.click(button('Admin'));
    await screen.findByText('bob@example.com');
    expect(screen.queryByRole('button', { name: /^Delete account/ })).toBeNull();
    const [bob] = (await administration.people()).accounts;
    if (!bob) throw new Error('nobody to delete');
    administration.people.mockResolvedValue({
      accounts: [{ ...bob, disabled: true }],
      invitations: [],
    });
    await user.click(button('Disable: bob@example.com'));
    await user.click(await screen.findByRole('button', { name: /^Delete account: bob/ }));
    expect(screen.getByText(/personal vault .* cannot be undone/)).toBeTruthy();
    expect(administration.deleteAccount).not.toHaveBeenCalled();
    await user.click(button('Delete account'));
    expect(administration.deleteAccount).toHaveBeenCalledWith(bob.id);
  });

  it('limits the time until locking to the rules of the server', async () => {
    localStorage.setItem('cyphrnex.lockMinutes', '480');
    const vault = createFakeVault([], { policies: { maxLockMinutes: 5 } });
    const user = await unlock(vault);
    await user.click(button('Settings'));
    const select = screen.getByLabelText('Lock without input after');
    expect([...select.querySelectorAll('option')].map((option) => option.textContent)).toEqual([
      '1 minute',
      '5 minutes',
    ]);
    expect(select).toHaveProperty('value', '5');
  });
});

function fakeAdministration() {
  return {
    people: vi.fn<Administration['people']>().mockResolvedValue({
      accounts: [
        {
          id: '1',
          email: 'bob@example.com',
          administrator: false,
          disabled: false,
          secondFactor: true,
          linked: true,
        },
      ],
      invitations: [],
    }),
    invite: vi
      .fn<Administration['invite']>()
      .mockResolvedValue({ code: 'SYNTHETICCODE', emailed: true }),
    mail: vi.fn<Administration['mail']>().mockResolvedValue({ settings: null, failed: false }),
    saveMail: vi.fn<Administration['saveMail']>().mockResolvedValue(),
    removeMail: vi.fn<Administration['removeMail']>().mockResolvedValue(),
    withdraw: vi.fn<Administration['withdraw']>(),
    change: vi.fn<Administration['change']>(),
    deleteAccount: vi.fn<Administration['deleteAccount']>().mockResolvedValue(),
    resetSecondFactor: vi.fn<Administration['resetSecondFactor']>().mockResolvedValue(),
    unlinkCompany: vi.fn<Administration['unlinkCompany']>().mockResolvedValue(),
    providers: vi.fn<Administration['providers']>().mockResolvedValue([
      {
        id: 'entra',
        name: 'Example Ltd',
        issuer: 'https://login.example.com',
        clientId: 'client',
        directory: null,
        domains: ['example.com'],
        trustsEmail: false,
        registers: false,
        enabled: true,
      },
    ]),
    saveProvider: vi.fn<Administration['saveProvider']>().mockResolvedValue(),
    removeProvider: vi.fn<Administration['removeProvider']>().mockResolvedValue(),
    events: vi.fn<Administration['events']>().mockResolvedValue({ events: [], more: false }),
    policies: vi.fn<Administration['policies']>().mockResolvedValue(fakePolicies),
    personalVaults: vi.fn<Administration['personalVaults']>().mockResolvedValue({ accounts: 3 }),
    system: vi.fn<Administration['system']>().mockResolvedValue({
      version: '1.2.3',
      certificate: {
        automatic: true,
        failed: true,
        expiresAt: Date.now() / 1000 + 5 * 24 * 60 * 60,
        issuer: 'Example CA',
        names: ['vault.example.com'],
        fingerprint: 'AB12',
        temporary: false,
        replaceable: false,
        requested: false,
      },
    }),
    checkCertificate: vi.fn<Administration['checkCertificate']>(),
    replaceCertificate: vi.fn<Administration['replaceCertificate']>(),
    requestCertificate: vi.fn<Administration['requestCertificate']>().mockResolvedValue('request'),
    backups: vi
      .fn<Administration['backups']>()
      .mockResolvedValue({ enabled: true, latestAt: 1_700_000_000, count: 3, failed: true }),
    setPolicies: vi
      .fn<Administration['setPolicies']>()
      .mockRejectedValueOnce(new Error('confirmationRequired'))
      .mockResolvedValue(),
  };
}

it('lets administrators set up email and invite people', async () => {
  const administration = fakeAdministration();
  const user = await unlock(createFakeVault([], { administration }));
  await user.click(button('Admin'));
  const mail = within(await screen.findByRole('form', { name: 'Email' }));
  await user.type(mail.getByLabelText('Mail server'), 'smtp.example.com');
  await user.type(mail.getByLabelText(/User name/), 'vault');
  await user.type(mail.getByLabelText('Password for the mail server'), 'synthetic');
  await user.type(mail.getByLabelText(/Sender/), 'vault@example.com');
  await user.selectOptions(mail.getByLabelText('Encryption'), 'immediate');
  await user.click(mail.getByRole('button', { name: 'Save' }));
  expect(await screen.findByText(/A test message/)).toBeTruthy();
  expect(administration.saveMail).toHaveBeenCalledWith(
    {
      host: 'smtp.example.com',
      port: 465,
      startsPlain: false,
      username: 'vault',
      sender: 'vault@example.com',
      language: 'en',
    },
    'synthetic',
  );
  await user.type(screen.getByRole('textbox', { name: 'Email' }), 'carol@example.com');
  await user.click(screen.getByRole('button', { name: 'Create invitation' }));
  expect(await screen.findByText(/were sent to carol@example.com/)).toBeTruthy();
});

it('lets administrators send email through Microsoft 365', async () => {
  const administration = fakeAdministration();
  const user = await unlock(createFakeVault([], { administration }));
  await user.click(button('Admin'));
  const mail = within(await screen.findByRole('form', { name: 'Email' }));
  await user.selectOptions(mail.getByLabelText('Sign-in at the mail server'), 'microsoft');
  await user.type(mail.getByLabelText(/tenant/), 'synthetic-tenant');
  await user.type(mail.getByLabelText(/client\) ID/), 'synthetic-client');
  await user.type(mail.getByLabelText('Client secret'), 'synthetic');
  await user.type(mail.getByLabelText('Mailbox that sends'), 'vault@example.com');
  await user.type(mail.getByLabelText(/Sender/), 'vault@example.com');
  await user.click(mail.getByRole('button', { name: 'Save' }));
  expect(await screen.findByText(/A test message/)).toBeTruthy();
  expect(administration.saveMail).toHaveBeenCalledWith(
    {
      host: 'smtp.office365.com',
      port: 587,
      startsPlain: true,
      username: 'vault@example.com',
      sender: 'vault@example.com',
      language: 'en',
      application: {
        tokenAddress: 'https://login.microsoftonline.com/synthetic-tenant/oauth2/v2.0/token',
        clientId: 'synthetic-client',
        scope: 'https://outlook.office365.com/.default',
      },
    },
    'synthetic',
  );
});

it('lets administrators replace the certificate', async () => {
  const administration = fakeAdministration();
  const facts = {
    names: ['vault.example.com'],
    issuer: 'Example Issuing',
    beginsAt: 1_700_000_000,
    expiresAt: 4_000_000_000,
    fingerprint: 'CD34',
    trusted: false,
  };
  administration.system.mockResolvedValue({
    version: '1.2.3',
    certificate: {
      ...facts,
      automatic: false,
      failed: false,
      temporary: true,
      replaceable: true,
      requested: false,
    },
  });
  administration.checkCertificate
    .mockRejectedValueOnce(new Error('certificateOtherKey'))
    .mockResolvedValue(facts);
  administration.replaceCertificate
    .mockRejectedValueOnce(new Error('confirmationRequired'))
    .mockResolvedValue(facts);
  const user = await unlock(createFakeVault([], { administration }));
  await user.click(button('Admin'));
  expect(await screen.findByText(/There is no certificate yet/)).toBeTruthy();
  const form = within(screen.getByRole('form', { name: 'Replace the certificate' }));
  const file = (text: string) => new File([text], 'synthetic.pem');
  await user.upload(form.getByLabelText(/^Certificate/), file('chain'));
  await user.upload(form.getByLabelText('Private key'), file('wrong'));
  await user.click(form.getByRole('button', { name: 'Check' }));
  expect(await screen.findByText(/does not belong to this certificate/)).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Use this certificate' })).toBeNull();

  await user.upload(form.getByLabelText('Private key'), file('key'));
  await user.click(form.getByRole('button', { name: 'Check' }));
  expect(await screen.findByText(/does not know this authority/)).toBeTruthy();
  await user.click(button('Use this certificate'));
  // Nothing else can be chosen while the password is asked for.
  await screen.findByLabelText('Master password');
  expect(form.getByLabelText('Private key')).toHaveProperty('disabled', true);
  await user.type(await screen.findByLabelText('Master password'), 'synthetic');
  await user.click(button('Confirm it is you'));
  expect(await screen.findByText(/new certificate is in use/)).toBeTruthy();
  expect(administration.replaceCertificate).toHaveBeenLastCalledWith({
    chain: 'chain',
    key: 'key',
  });
});

it('lets administrators set rules and reset second factors', async () => {
  const administration = fakeAdministration();
  const user = await unlock(createFakeVault([], { administration }));
  await user.click(button('Admin'));
  await user.click(
    await screen.findByRole('button', { name: 'Reset second factor: bob@example.com' }),
  );
  expect(administration.resetSecondFactor).toHaveBeenCalledWith('1');
  await user.click(button('Unlink company account: bob@example.com'));
  expect(administration.unlinkCompany).toHaveBeenCalledWith('1');

  await user.click(button('Change: Example Ltd'));
  const provider = within(screen.getByRole('form', { name: 'Company accounts' }));
  expect(provider.getByText(/\/api\/auth\/company\/[^/]+\/callback$/)).toBeTruthy();
  await user.type(provider.getByLabelText(/Email domains/), ', example.org');
  await user.click(provider.getByRole('button', { name: 'Save' }));
  expect(await screen.findByText(/The provider answered/)).toBeTruthy();
  // An untouched secret is kept, not overwritten.
  expect(administration.saveProvider).toHaveBeenCalledWith(
    expect.objectContaining({ domains: ['example.com', 'example.org'], clientSecret: null }),
  );
  await user.click(button('Add provider'));
  await user.selectOptions(screen.getByLabelText('Kind'), 'directory');
  const added = within(screen.getByRole('form', { name: 'Company accounts' }));
  expect(added.queryByText(/callback$/)).toBeNull();
  await user.type(added.getByLabelText(/Name for/), 'Office');
  await user.type(added.getByLabelText(/Address of the directory/), 'ldaps://dc.example.com');
  await user.type(added.getByLabelText(/Account for searching/), 'cn=vault');
  await user.type(added.getByLabelText('Password of this account'), 'synthetic');
  await user.type(added.getByLabelText(/Where to search/), 'dc=example');
  await user.type(added.getByLabelText(/Email domains/), 'example.com');
  await user.click(added.getByRole('button', { name: 'Save' }));
  expect(administration.saveProvider).toHaveBeenLastCalledWith(
    expect.objectContaining({
      issuer: 'ldaps://dc.example.com',
      clientSecret: 'synthetic',
      trustsEmail: true,
      directory: {
        base: 'dc=example',
        filter: '(&(objectCategory=person)(objectClass=user))',
        disables: true,
      },
    }),
  );
  await user.click(await screen.findByRole('button', { name: 'Remove: Example Ltd' }));
  expect(administration.removeProvider).toHaveBeenCalledWith('entra');
  expect(await screen.findByText(/failed or is overdue/)).toBeTruthy();
  expect(screen.getByText(/3 backups/)).toBeTruthy();
  expect(screen.getByText('Version 1.2.3')).toBeTruthy();
  expect(screen.getByText(/from Example CA/)).toBeTruthy();
  expect(screen.getByText(/renewal of the certificate failed.*valid only until/)).toBeTruthy();
  await user.selectOptions(await screen.findByLabelText('This installation is for'), 'enterprise');
  await user.click(screen.getByLabelText('People may use a personal vault'));
  // Nobody should prohibit what people use without knowing it.
  expect(await screen.findByText(/People with records in a personal vault: 3/)).toBeTruthy();
  await user.click(await screen.findByLabelText(/Require a second factor/));
  await user.clear(screen.getByLabelText(/Days until records/));
  await user.type(screen.getByLabelText(/Days until records/), '7');
  const rules = within(screen.getByRole('form', { name: 'Rules for everyone' }));
  await user.click(rules.getByRole('button', { name: 'Save' }));
  await user.type(await screen.findByLabelText('Master password'), 'synthetic');
  await user.click(button('Confirm it is you'));
  expect(await screen.findByText(/apply at the next sign-in/)).toBeTruthy();
  expect(administration.setPolicies).toHaveBeenCalledWith({
    ...fakePolicies,
    profile: 'enterprise',
    personalVaults: false,
    secondFactorRequired: true,
    trashDays: 7,
  });
});

it('clears the clipboard after a while', async () => {
  const user = await unlock();
  await user.click(button(/GitHub/));
  vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] });
  vi.spyOn(document, 'hasFocus').mockReturnValue(false);
  const write = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue();
  act(() => {
    button('Copy Password').click();
  });
  await vi.advanceTimersByTimeAsync(61_000);
  // Browsers refuse to clear it while another window is active.
  expect(write.mock.calls).toEqual([[SECRET]]);
  vi.spyOn(document, 'hasFocus').mockReturnValue(true);
  window.dispatchEvent(new Event('focus'));
  expect(write).toHaveBeenLastCalledWith('');
});

describe('vault', () => {
  it('filters by search text, tag and kind', async () => {
    const user = await unlock();
    expect(titles()).toEqual(['GitHub', 'Grafana']);
    await user.type(screen.getByRole('searchbox'), 'GRAF');
    expect(titles()).toEqual(['Grafana']);
    await user.clear(screen.getByRole('searchbox'));
    await user.click(button('work'));
    expect(titles()).toEqual(['GitHub']);
    await user.click(button('Website logins'));
    expect(titles()).toHaveLength(2);
    await user.type(screen.getByRole('searchbox'), SECRET);
    expect(screen.getByText('No matching items')).toBeTruthy();
  });

  it('keeps secrets out of the page until revealed, and hides them on navigation', async () => {
    const user = await unlock();
    await user.click(button(/GitHub/));
    expect(document.body.innerHTML).not.toContain(SECRET);
    await user.click(button('Show Password'));
    expect(screen.getByText(SECRET)).toBeTruthy();
    await user.click(button(/Grafana/));
    expect(document.body.innerHTML).not.toMatch(/synthetic-/);
    await user.click(button('Copy Notes'));
    expect(await navigator.clipboard.readText()).toBe('synthetic-note');
    expect(document.body.innerHTML).not.toMatch(/synthetic-/);
  });

  it('adds a record and stores nothing in the browser', async () => {
    const vault = createFakeVault();
    const user = await unlock(vault);
    await user.click(button('Add record'));
    await user.type(screen.getByLabelText('Title'), 'New service');
    await user.type(screen.getByLabelText('Username'), 'alice');
    await user.type(screen.getByLabelText('Password'), SECRET);
    await user.type(screen.getByLabelText(/^Secret key/), 'not base32!');
    await user.click(button('Save'));
    expect(screen.getByRole('alert').textContent).toContain('Base32');
    await user.clear(screen.getByLabelText(/^Secret key/));
    await user.type(screen.getByLabelText(/^Secret key/), 'MFRGG');
    await user.click(button('Add concealed field'));
    await user.type(screen.getByLabelText('Field name'), 'PIN');
    await user.type(screen.getByLabelText('PIN'), '1234');
    await user.click(button('Save'));

    expect(await screen.findByRole('heading', { level: 1, name: 'New service' })).toBeTruthy();
    expect(document.body.innerHTML).not.toContain(SECRET);
    const [record] = vault.records();
    expect(record?.fields.map((field) => field.name)).toEqual(['username', 'password', 'PIN']);
    expect(vault.revealField(record?.id ?? '', 2)).toBe('1234');
    expect(JSON.stringify([localStorage, sessionStorage])).not.toMatch(
      /alice|New service|synthetic-value/,
    );
  });

  it('changes a record without touching unseen secrets', async () => {
    const vault = sampleVault();
    const save = vi.spyOn(vault, 'save');
    const user = await unlock(vault);
    await user.click(button(/Grafana/));
    await user.click(button('Edit'));
    expect(screen.getByLabelText('Password').getAttribute('placeholder')).toBe('Unchanged');
    expect(document.body.innerHTML).not.toMatch(/synthetic-/);
    await user.clear(screen.getByLabelText('Title'));
    await user.type(screen.getByLabelText('Title'), 'Grafana 2');
    await user.click(button('Save'));
    await screen.findByRole('heading', { level: 1, name: 'Grafana 2' });
    expect(JSON.stringify(save.mock.calls)).not.toContain('synthetic-');
    const id = vault.records().find((record) => record.title === 'Grafana 2')?.id ?? '';
    expect(vault.revealField(id, 1)).toBe(SECRET);
    expect(vault.revealNotes(id)).toBe('synthetic-note');
  });

  it('moves records to the trash, restores them and erases only after confirmation', async () => {
    const vault = sampleVault();
    const user = await unlock(vault);
    await user.click(button(/Grafana/));
    vi.spyOn(vault, 'remove').mockRejectedValueOnce(new CodedError('network'));
    await user.click(button('Move to trash'));
    expect((await screen.findByRole('alert')).textContent).toContain('cannot be reached');
    await user.click(button('Move to trash'));
    await waitFor(() => {
      expect(titles()).toEqual(['GitHub']);
    });

    await user.click(button('Trash'));
    await user.click(button(/Grafana/));
    expect(screen.getByText(/Deleted for good after 30 days/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull();
    await user.click(button('Restore'));
    expect(await screen.findByText('The trash is empty.')).toBeTruthy();
    await user.click(button('All items'));
    expect(titles()).toEqual(['GitHub', 'Grafana']);

    await user.click(button(/Grafana/));
    await user.click(button('Move to trash'));
    await user.click(button('Trash'));
    await user.click(button(/Grafana/));
    await user.click(button('Delete now'));
    await user.click(button('Cancel'));
    expect(vault.records()).toHaveLength(2);
    await user.click(button('Delete now'));
    await user.click(button('Delete permanently'));
    await waitFor(() => {
      expect(vault.records()).toHaveLength(1);
    });
  });

  it('shows and restores earlier versions', async () => {
    const vault = sampleVault();
    const user = await unlock(vault);
    await user.click(button(/Grafana/));
    await user.click(button('Edit'));
    await user.type(screen.getByLabelText('Password'), 'changed');
    await user.click(button('Save'));
    await user.click(await screen.findByRole('button', { name: 'Show earlier versions' }));
    await user.click(await screen.findByText(/^Version from/));
    expect(document.body.innerHTML).not.toContain(SECRET);
    const history = within(screen.getByRole('region', { name: 'Earlier versions' }));
    await user.click(history.getByRole('button', { name: 'Show Password' }));
    expect(history.getByText(SECRET)).toBeTruthy();
    await user.click(history.getByRole('button', { name: 'Restore this version' }));
    await screen.findByRole('button', { name: 'Show earlier versions' });
    const id = vault.records().find((record) => record.title === 'Grafana')?.id ?? '';
    expect(vault.revealField(id, 1)).toBe(SECRET);
  });

  it('generates passwords and passphrases', async () => {
    const vault = createFakeVault();
    const user = await unlock(vault);
    await user.click(button('Add record'));
    await user.type(screen.getByLabelText('Title'), 'New service');
    await user.click(button('Rules for new passwords'));
    for (const name of ['a–z', 'A–Z', '0–9']) await user.click(screen.getByLabelText(name));
    // The last set cannot be switched off.
    await user.click(screen.getByLabelText('Symbols'));
    expect(screen.getByLabelText('Symbols')).toHaveProperty('checked', true);
    await user.click(screen.getByRole('radio', { name: 'Passphrase' }));
    await user.click(button('Use'));
    await user.click(button('Save'));
    await screen.findByRole('heading', { level: 1, name: 'New service' });
    expect(vault.revealField(vault.records()[0]?.id ?? '', 1)).toBe('word-word-word-word-word');
  });

  it('fills in a password with one click, by the rules used last', async () => {
    const vault = createFakeVault();
    const generate = vi.spyOn(vault, 'generate');
    const user = await unlock(vault);
    await user.click(button('Add record'));
    await user.type(screen.getByLabelText('Title'), 'New service');
    await user.click(button('Rules for new passwords'));
    await user.click(screen.getByRole('radio', { name: 'Password' }));
    await user.click(screen.getByLabelText('Symbols'));
    await user.click(button('Use'));
    await user.click(button('Generate: Password'));
    expect(generate).toHaveBeenLastCalledWith(expect.objectContaining({ symbols: false }));
    const input = screen.getByLabelText('Password');
    // Shown, so that nobody saves something unseen.
    expect(input).toHaveProperty('type', 'text');
    const value = generate.mock.results.at(-1)?.value as string;
    expect(input).toHaveProperty('value', value);
    await user.click(button('Save'));
    await screen.findByRole('heading', { level: 1, name: 'New service' });
    expect(vault.revealField(vault.records()[0]?.id ?? '', 1)).toBe(value);
  });

  it('reports problems and leads to the record', async () => {
    const vault = createFakeVault([login('GitHub', 'dev-team')], {
      findings: (records) =>
        records.map(({ id }) => ({
          record: id,
          weak: true,
          reused: 0,
          duplicate: false,
          withoutOtp: false,
          insecureUrl: false,
          old: false,
          exposed: false,
        })),
    });
    const user = await unlock(vault);
    await user.click(button('Security report'));
    expect(screen.getByRole('heading', { name: 'Weak passwords: 1' })).toBeTruthy();
    expect(screen.queryByText(/Reused/)).toBeNull();
    await user.click(within(screen.getByRole('main')).getByRole('button', { name: 'GitHub' }));
    expect(screen.getByRole('heading', { level: 1, name: 'GitHub' })).toBeTruthy();
  });

  it('warns about data that failed verification', async () => {
    const user = await unlock({ ...sampleVault(), rejected: 2 });
    expect(screen.getByRole('alert').textContent).toContain('2 items could not be verified');
    await user.click(button(/GitHub/));
    expect(screen.getByText(/could not be verified/)).toBeTruthy();
  });

  it('supports the keyboard', async () => {
    const user = await unlock();
    await user.keyboard('{Control>}k{/Control}');
    await waitFor(() => {
      expect(document.activeElement).toBe(screen.getByRole('searchbox'));
    });
    // Add record, refresh, first record.
    for (let stop = 0; stop < 5; stop++) await user.tab();
    await user.keyboard('{ArrowDown}{Enter}');
    expect(screen.getByRole('heading', { level: 1, name: 'Grafana' })).toBeTruthy();
  });
});

describe('authenticator', () => {
  it('shows codes of all records, warns before they expire and copies them', async () => {
    vi.spyOn(Date, 'now').mockReturnValue(59_000);
    const user = await unlock();
    await user.click(button('Codes'));
    expect(screen.getByRole('group', { name: 'Code for GitHub' }).textContent).toBe('287 082');
    expect(screen.getByText('Expires in 1 s')).toBeTruthy();
    await user.click(button('Copy Code for GitHub'));
    expect(await navigator.clipboard.readText()).toBe('287082');
    await user.click(button('Add an authenticator'));
    const kind = screen.getByLabelText('Type');
    expect(kind instanceof HTMLSelectElement && kind.value).toBe('authenticator');
  });
});

describe('preferences', () => {
  it('persists theme and language, and nothing else', async () => {
    const user = await unlock();
    await user.click(button('Settings'));
    await user.click(screen.getByRole('radio', { name: 'Midnight' }));
    await user.selectOptions(screen.getByLabelText('Language'), 'ru');
    expect(document.documentElement.dataset.theme).toBe('midnight');
    expect(document.documentElement.lang).toBe('ru');
    expect(JSON.parse(JSON.stringify(localStorage))).toEqual({
      'cyphrnex.theme': 'midnight',
      'cyphrnex.language': 'ru',
      'cyphrnex.lockMinutes': '10',
      'cyphrnex.clipboardSeconds': '60',
    });
    expect(screen.getByRole('link', { name: 'Исходный код' })).toBeTruthy();
  });

  it('ignores tampered preferences', () => {
    localStorage.setItem('cyphrnex.theme', '"><script>');
    render(<App />);
    expect(document.documentElement.dataset.theme).toBe('graphite');
  });
});

it('has no detectable accessibility violations', async () => {
  // jsdom has no layout; token contrast is covered by the themes package.
  const options = { rules: { 'color-contrast': { enabled: false } } };
  async function check() {
    expect((await axe.run(document.body, options)).violations).toEqual([]);
  }
  render(<App />);
  await check();
  cleanup();

  const user = await unlock();
  await user.click(button(/GitHub/));
  await user.click(button('Show earlier versions'));
  await check();
  await user.click(button('Edit'));
  await user.click(button('Rules for new passwords'));
  await check();
  await user.click(button('Codes'));
  await check();
  await user.click(button('Settings'));
  await screen.findByText(/this session/);
  await check();
});
