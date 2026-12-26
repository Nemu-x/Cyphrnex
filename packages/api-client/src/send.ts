import { CodedError, errorCode } from './errors.ts';

export interface Options {
  /** Origin of the server. Empty for the web vault, which the server itself delivers. */
  server?: string;
  /** Use a bearer token kept in memory. For clients that cannot use cookies. */
  useToken?: boolean;
}

/** Prepared by the client core. */
export interface Request {
  method: string;
  path: string;
  body: unknown;
}

/** Transports a JSON text and returns the answer. */
export type Send = (method: string, path: string, body?: string) => Promise<string>;

export function createSender({ server = '', useToken = false }: Options) {
  let token: string | undefined;
  let account: string | undefined;
  const send: Send = async (method, path, body) => {
    const headers: Record<string, string> = {};
    if (body !== undefined) headers['content-type'] = 'application/json';
    if (useToken) headers['x-cyphrnex-client'] = 'extension';
    if (token) headers['authorization'] = `Bearer ${token}`;
    // Another tab may have signed in to another account with the same cookie.
    if (account) headers['x-cyphrnex-account'] = account;
    let response: Response;
    let text: string;
    try {
      response = await fetch(server + path, {
        method,
        headers,
        body: body ?? null,
        cache: 'no-store',
        credentials: useToken ? 'omit' : 'same-origin',
        redirect: 'error',
        referrerPolicy: 'no-referrer',
      });
      text = await response.text();
    } catch {
      throw new CodedError('network');
    }
    // The server replaces the token whenever the session gains rights.
    if (useToken) token = response.headers.get('x-cyphrnex-token') ?? token;
    if (!response.ok) throw new CodedError(serverError(response.status, text));
    return text;
  };
  return {
    send,
    setToken: (value: string | undefined) => {
      token = value;
    },
    setAccount: (value: string) => {
      account = value;
    },
  };
}

function serverError(status: number, text: string) {
  try {
    const body = JSON.parse(text) as { error?: unknown };
    if (typeof body.error === 'string') return errorCode(new Error(body.error));
  } catch {
    // Nginx answers with HTML.
  }
  if (status === 429) return 'tooManyAttempts';
  return status >= 502 && status <= 504 ? 'network' : 'internal';
}

/** Lets the browser show a busy state before a computation blocks the page. */
export async function nextFrame() {
  await new Promise((resolve) => setTimeout(resolve, 30));
}
