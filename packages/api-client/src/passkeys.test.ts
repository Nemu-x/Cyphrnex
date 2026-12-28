import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createPasskey, getPasskey } from './passkeys.ts';

const secret = new Uint8Array(32).fill(7);

interface Prf {
  enabled?: boolean;
  results?: { first: ArrayBuffer };
}

/** Like the class of browsers, whose JSON contains the results of all extensions. */
class Credential {
  readonly rawId = new Uint8Array([1]).buffer;
  static parseCreationOptionsFromJSON = (options: object) => ({ rp: { id: 'a.test' }, ...options });
  static parseRequestOptionsFromJSON = (options: object) => ({ ...options });
  constructor(private readonly prf?: Prf) {}
  getClientExtensionResults() {
    return this.prf ? { prf: this.prf } : {};
  }
  toJSON() {
    const first = this.prf?.results && Array.from(new Uint8Array(this.prf.results.first));
    return { id: 'AQ', clientExtensionResults: { prf: { results: { first } } } };
  }
}

const results = () => ({ first: secret.slice().buffer });
const create = vi.fn<(options: unknown) => Promise<Credential>>();
const get = vi.fn<(options: unknown) => Promise<Credential>>();
const options = { publicKey: { challenge: 'from the server', extensions: { credProps: true } } };

beforeEach(() => {
  create.mockReset();
  get.mockReset();
  vi.stubGlobal('PublicKeyCredential', Credential);
  vi.stubGlobal('navigator', { credentials: { create, get } });
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe('a passkey that opens the vault', () => {
  it('keeps its secret out of what the server gets', async () => {
    create.mockResolvedValue(new Credential({ enabled: true, results: results() }));
    get.mockResolvedValue(new Credential({ results: results() }));
    for (const answer of [await createPasskey(options), await getPasskey(options, true)]) {
      expect(answer.secret).toEqual(secret);
      expect(answer.credential).toEqual({ id: 'AQ', clientExtensionResults: {} });
    }
    expect(create.mock.calls[0]?.[0]).toMatchObject({
      publicKey: { challenge: 'from the server', extensions: { credProps: true, prf: {} } },
    });
  });

  it('is asked once more if the device computes nothing while creating it', async () => {
    create.mockResolvedValue(new Credential({ enabled: true }));
    get.mockResolvedValue(new Credential({ results: results() }));
    expect((await createPasskey(options)).secret).toEqual(secret);
    expect(get.mock.calls[0]?.[0]).toMatchObject({
      publicKey: { rpId: 'a.test', userVerification: 'required' },
    });
    // The second question may be refused. The passkey exists already.
    get.mockRejectedValue(new Error('NotAllowedError'));
    expect(await createPasskey(options)).toMatchObject({ credential: { id: 'AQ' }, secret: null });
  });
});

describe('a passkey that cannot', () => {
  it('is still a second factor', async () => {
    create.mockResolvedValue(new Credential());
    expect((await createPasskey(options)).secret).toBeNull();
    expect(get).not.toHaveBeenCalled();
  });

  it('gives no secret of another size', async () => {
    get.mockResolvedValue(new Credential({ results: { first: new Uint8Array(16).buffer } }));
    expect((await getPasskey(options, true)).secret).toBeNull();
  });

  it('is not asked for the secret where nobody needs it', async () => {
    get.mockResolvedValue(new Credential());
    await getPasskey(options);
    expect(JSON.stringify(get.mock.calls)).not.toContain('prf');
  });
});
