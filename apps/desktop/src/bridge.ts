import { CodedError, type Options } from '@cyphrnex/api-client';
import type { Desktop, DesktopSignal } from '@cyphrnex/web/platform.ts';
import { Channel, invoke } from '@tauri-apps/api/core';

/** The only connection to the program around the window. Commands: `src-tauri/src/commands.rs`. */

export interface WindowSettings {
  closeToTray: boolean;
  lockWhenHidden: boolean;
  /** Together with the computer. */
  lockWithSystem: boolean;
}

export interface State extends WindowSettings {
  server: string | null;
  version: string;
  /** Whether the program notices that the computer is locked. */
  canLockWithSystem: boolean;
}

export const loadState = () => invoke<State>('state');
export const changeWindow = (window: WindowSettings) => invoke<undefined>('change', { window });
export const describe: Desktop['describe'] = (labels) => {
  // Without a tray icon, the window itself still offers everything.
  invoke('describe', { labels }).catch(() => undefined);
};
export const openWebVault = () => {
  invoke('open_web_vault').catch(() => undefined);
};
export const quit = () => {
  void invoke('quit');
};

const connectProblems = ['serverInvalid', 'serverUnknown', 'certificate', 'notSaved'] as const;
export type ConnectProblem = (typeof connectProblems)[number];

/** Returns the origin of the server, or why it cannot be used. */
export async function connectTo(
  address: string,
): Promise<{ server: string } | { problem: ConnectProblem }> {
  try {
    return { server: await invoke<string>('connect', { address }) };
  } catch (error) {
    return { problem: connectProblems.find((known) => known === error) ?? 'serverUnknown' };
  }
}

/** Hands a request to the program, which sends it to the chosen server and nowhere else. */
export const transport: NonNullable<Options['transport']> = async (url, init) => {
  const headers = new Headers(init.headers);
  const { origin, pathname, search } = new URL(url);
  const { status, body, token } = await invoke<{
    status: number;
    body: string;
    token: string | null;
  }>('request', {
    request: {
      server: origin,
      method: init.method ?? 'GET',
      path: pathname + search,
      body: typeof init.body === 'string' ? init.body : null,
      token: headers.get('authorization')?.replace(/^Bearer /, '') ?? null,
      account: headers.get('x-cyphrnex-account'),
    },
  });
  // These may not have a body, not even an empty one.
  const isEmpty = [204, 205, 304].includes(status);
  return new Response(isEmpty ? null : body, {
    status,
    headers: token === null ? {} : { 'x-cyphrnex-token': token },
  });
};

export const copy = (value: string, seconds: number) =>
  invoke<undefined>('copy', { value, seconds });

export async function saveFile(name: string, type: string, content: string | Blob) {
  const bytes = new Uint8Array(await new Blob([content], { type }).arrayBuffer());
  try {
    return await invoke<boolean>('save_file', bytes, {
      headers: { 'x-name': encodeURIComponent(name) },
    });
  } catch {
    throw new CodedError('fileNotSaved');
  }
}

type Listener = (signal: DesktopSignal) => void;
let listener: Listener | null = null;
let isWatching = false;

/** One listener at a time. The channel stays, so that no signal is lost between two. */
export function watch(next: Listener) {
  listener = next;
  if (!isWatching) {
    isWatching = true;
    void invoke('watch', { channel: new Channel<DesktopSignal>((signal) => listener?.(signal)) });
  }
  return () => {
    if (listener === next) listener = null;
  };
}
