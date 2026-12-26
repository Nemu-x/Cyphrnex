import { cleanup, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, expect, it, vi } from 'vitest';
import type { Desktop, DesktopSignal, Platform } from './platform.ts';
import { button, PASSWORD, sampleVault, unlock } from './testing.tsx';

afterEach(() => {
  cleanup();
  localStorage.clear();
});

/** Stands in for the program around the window. */
function createDesktop() {
  let listener: (signal: DesktopSignal) => void = () => undefined;
  const desktop = {
    settings: <p>settings of the program</p>,
    openWebVault: vi.fn(),
    changeServer: vi.fn(),
    describe: vi.fn(),
    watch: (next: typeof listener) => {
      listener = next;
      return () => undefined;
    },
    quit: vi.fn(),
  } satisfies Desktop;
  const platform: Platform = {
    server: 'https://vault.example.test',
    save: () => Promise.resolve(true),
    desktop,
  };
  return {
    desktop,
    platform,
    signal: (signal: DesktopSignal) => {
      listener(signal);
    },
  };
}

it('keeps the session when the program locks, and needs the master password again', async () => {
  const { platform, signal } = createDesktop();
  const vault = sampleVault();
  const end = vi.spyOn(vault, 'lock');
  const user = await unlock(vault, platform);
  signal('lock');
  const password = await screen.findByLabelText('Master password');
  expect(document.body.innerHTML).not.toContain('GitHub');
  expect(end).not.toHaveBeenCalled();
  await user.type(password, 'wrong');
  await user.click(button('Unlock'));
  expect((await screen.findByRole('alert')).textContent).toContain('is wrong');
  await user.clear(password);
  await user.type(password, PASSWORD);
  await user.click(button('Unlock'));
  expect(await screen.findByRole('navigation')).toBeTruthy();
});

it('does not open a vault that was asked to lock while it was opening', async () => {
  const { platform, signal } = createDesktop();
  const vault = sampleVault();
  const user = await unlock(vault, platform);
  let finish: () => void = () => undefined;
  const original = vault.suspend.bind(vault);
  const suspend = vi.spyOn(vault, 'suspend').mockImplementation(() => {
    const locked = original();
    return {
      ...locked,
      unlock: async (password) => {
        await new Promise<void>((resolve) => {
          finish = resolve;
        });
        return locked.unlock(password);
      },
    };
  });
  signal('lock');
  await user.type(await screen.findByLabelText('Master password'), PASSWORD);
  await user.click(button('Unlock'));
  signal('lock');
  finish();
  await waitFor(() => {
    expect(suspend).toHaveBeenCalledTimes(2);
  });
  expect(screen.queryByRole('navigation')).toBeNull();
  // Using the window again is enough to open it.
  await user.type(await screen.findByLabelText('Master password'), PASSWORD);
  await user.click(button('Unlock'));
  finish();
  expect(await screen.findByRole('navigation')).toBeTruthy();
});

it('ends the session before the program quits, even if the server cannot be reached', async () => {
  const { desktop, platform, signal } = createDesktop();
  const vault = sampleVault();
  let fail: (cause: Error) => void = () => undefined;
  const end = vi.spyOn(vault, 'lock').mockReturnValue(
    new Promise((_, reject) => {
      fail = reject;
    }),
  );
  await unlock(vault, platform);
  signal('quit');
  expect(end).toHaveBeenCalledOnce();
  expect(desktop.quit).not.toHaveBeenCalled();
  fail(new Error('offline'));
  await waitFor(() => {
    expect(desktop.quit).toHaveBeenCalledOnce();
  });
});

it('has shortcuts that never discard an open editor', async () => {
  const { platform } = createDesktop();
  await unlock(sampleVault(), platform);
  const user = userEvent.setup();
  await user.keyboard('{Control>}[KeyN]{/Control}');
  await user.type(await screen.findByLabelText('Title'), 'Unfinished');
  await user.keyboard('{Control>}[Comma]{/Control}{Control>}[KeyN]{/Control}');
  expect(screen.getByLabelText('Title')).toHaveProperty('value', 'Unfinished');
  await user.click(button('Cancel'));
  await user.keyboard('{Control>}[Comma]{/Control}');
  expect(await screen.findByText('settings of the program')).toBeTruthy();
  await user.keyboard('{Control>}[KeyL]{/Control}');
  expect(await screen.findByRole('button', { name: 'Unlock' })).toBeTruthy();
});

it('names the entries of the menu in the language of the interface', async () => {
  const { desktop, platform } = createDesktop();
  await unlock(sampleVault(), platform);
  expect(desktop.describe).toHaveBeenLastCalledWith({
    open: 'Open Cyphrnex',
    lock: 'Lock',
    quit: 'Quit',
  });
});
