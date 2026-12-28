// Generates v1.json from the written format description, without using the Rust
// code, so that a mistake in either one makes the tests fail.
//
// TEST DATA ONLY. All keys and nonces are fixed and public. HChaCha20 is written
// out here because Node.js lacks it; never use this file for real encryption.
//
// Usage: node generate.mjs          writes v1.json
//        node generate.mjs --check  fails if v1.json is outdated
import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import * as crypto from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import process from 'node:process';
import { URL } from 'node:url';

const FORMAT = 1;
const hex = (bytes) => Buffer.from(bytes).toString('hex');
const fill = (byte, length) => Buffer.alloc(length, byte);
const u32 = (n) => Buffer.from([n >>> 24, n >>> 16, n >>> 8, n]);
const u64 = (n) => Buffer.concat([u32(0), u32(n)]);
const sha256 = (data) => crypto.createHash('sha256').update(data).digest();
const hmac = (key, data) => crypto.createHmac('sha256', key).update(data).digest();

// --- Published algorithms -------------------------------------------------

function hchacha20(key, nonce) {
  const input = Buffer.concat([Buffer.from('expand 32-byte k'), key, nonce]);
  const s = Uint32Array.from({ length: 16 }, (_, i) => input.readUInt32LE(i * 4));
  const rotate = (x, n) => (x << n) | (x >>> (32 - n));
  const quarter = (a, b, c, d) => {
    s[a] += s[b];
    s[d] = rotate(s[d] ^ s[a], 16);
    s[c] += s[d];
    s[b] = rotate(s[b] ^ s[c], 12);
    s[a] += s[b];
    s[d] = rotate(s[d] ^ s[a], 8);
    s[c] += s[d];
    s[b] = rotate(s[b] ^ s[c], 7);
  };
  for (let round = 0; round < 10; round += 1) {
    quarter(0, 4, 8, 12);
    quarter(1, 5, 9, 13);
    quarter(2, 6, 10, 14);
    quarter(3, 7, 11, 15);
    quarter(0, 5, 10, 15);
    quarter(1, 6, 11, 12);
    quarter(2, 7, 8, 13);
    quarter(3, 4, 9, 14);
  }
  const output = Buffer.alloc(32);
  [0, 1, 2, 3, 12, 13, 14, 15].forEach((word, i) => output.writeUInt32LE(s[word], i * 4));
  return output;
}

function chacha20Poly1305(key, nonce, aad, plaintext) {
  const cipher = crypto.createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad, { plaintextLength: plaintext.length });
  return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

const xchacha20Poly1305 = (key, nonce, aad, plaintext) =>
  chacha20Poly1305(
    hchacha20(key, nonce.subarray(0, 16)),
    Buffer.concat([fill(0, 4), nonce.subarray(16)]),
    aad,
    plaintext,
  );

const hkdf = (ikm, info) => Buffer.from(crypto.hkdfSync('sha256', ikm, '', info, 32));

const PKCS8 = {
  x25519: '302e020100300506032b656e04220420',
  ed25519: '302e020100300506032b657004220420',
};
const privateKey = (type, seed) =>
  crypto.createPrivateKey({
    key: Buffer.concat([Buffer.from(PKCS8[type], 'hex'), seed]),
    format: 'der',
    type: 'pkcs8',
  });
const publicBytes = (key) =>
  crypto.createPublicKey(key).export({ format: 'der', type: 'spki' }).subarray(-32);

// RFC 9180 base mode: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305.
function hpkeSeal(recipientPublic, ephemeral, info, aad, plaintext) {
  const label = Buffer.from('HPKE-v1');
  const extract = (suite, salt, name, ikm) =>
    hmac(salt.length ? salt : fill(0, 32), Buffer.concat([label, suite, Buffer.from(name), ikm]));
  const expand = (suite, prk, name, data, length) =>
    hmac(
      prk,
      Buffer.concat([Buffer.from([0, length]), label, suite, Buffer.from(name), data, fill(1, 1)]),
    ).subarray(0, length);

  const enc = publicBytes(ephemeral);
  const dh = crypto.diffieHellman({
    privateKey: ephemeral,
    publicKey: crypto.createPublicKey(recipientPublic),
  });
  const kem = Buffer.concat([Buffer.from('KEM'), Buffer.from([0, 0x20])]);
  const none = Buffer.alloc(0);
  const shared = expand(
    kem,
    extract(kem, none, 'eae_prk', dh),
    'shared_secret',
    Buffer.concat([enc, publicBytes(recipientPublic)]),
    32,
  );
  const suite = Buffer.concat([Buffer.from('HPKE'), Buffer.from([0, 0x20, 0, 1, 0, 3])]);
  const schedule = Buffer.concat([
    Buffer.from([0]),
    extract(suite, none, 'psk_id_hash', none),
    extract(suite, none, 'info_hash', info),
  ]);
  const secret = extract(suite, shared, 'secret', none);
  const key = expand(suite, secret, 'key', schedule, 32);
  const nonce = expand(suite, secret, 'base_nonce', schedule, 12);
  return { enc, ciphertext: chacha20Poly1305(key, nonce, aad, plaintext) };
}

// Check the pieces above against their publications before relying on them.
assert.equal(
  hex(
    hchacha20(
      Buffer.from(Array.from({ length: 32 }, (_, i) => i)),
      Buffer.from('000000090000004a0000000031415927', 'hex'),
    ),
  ),
  '82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc',
);
{
  const seed = (text) => privateKey('x25519', Buffer.from(text, 'hex'));
  const { ciphertext } = hpkeSeal(
    seed('8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb'),
    seed('f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600'),
    Buffer.from('4f6465206f6e2061204772656369616e2055726e', 'hex'),
    Buffer.from('Count-0'),
    Buffer.from('Beauty is truth, truth beauty'),
  );
  assert.equal(
    hex(ciphertext),
    '1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28',
  );
}

// --- Cyphrnex format, version 1 -------------------------------------------

const PURPOSE = {
  accountKeyForUnlock: 1,
  accountKeyForRecovery: 2,
  sealingPrivateKey: 3,
  signingPrivateKey: 4,
  personalCollectionKey: 5,
  collectionGrant: 6,
  collectionGrantSignature: 7,
  collectionName: 8,
  recordKey: 9,
  recordContent: 10,
  recordSignature: 11,
  deriveUnlockKey: 12,
  deriveRecoveryKey: 13,
  deriveRecoveryProof: 14,
  recoveryCodeChecksum: 15,
  organizationSigningKey: 16,
  organizationPin: 17,
  invitationSecret: 18,
  deriveInvitationAccess: 19,
  invitationVouch: 20,
  membershipCertificate: 21,
  previousCollectionKey: 22,
  // 23 to 27 belonged to ADR 0019 and are not used any more.
  corporateRecoveryStatement: 28,
  trusteeKeyGrant: 29,
  trusteeKeyGrantSignature: 30,
  previousRecoveryKey: 31,
  previousRecoveryKeySignature: 32,
  collectionEscrow: 33,
  collectionEscrowSignature: 34,
  accountKeyForPasskey: 35,
  derivePasskeyKey: 36,
};
const context = (purpose, ...fields) =>
  Buffer.concat([Buffer.from('cyphrnex'), Buffer.from([FORMAT, PURPOSE[purpose]]), ...fields]);

let nonceCounter = 0;
function encrypt(key, aad, plaintext) {
  const nonce = fill((nonceCounter += 1), 24);
  return Buffer.concat([
    Buffer.from([FORMAT]),
    nonce,
    xchacha20Poly1305(key, nonce, aad, plaintext),
  ]);
}
function pad(content) {
  const marked = Buffer.concat([content, Buffer.from([0x80])]);
  return Buffer.concat([marked, fill(0, Math.ceil(marked.length / 256) * 256 - marked.length)]);
}
function base32(bytes) {
  const bits = [...bytes].map((byte) => byte.toString(2).padStart(8, '0')).join('');
  return bits.replace(/.{5}/g, (five) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[parseInt(five, 2)]);
}

const account = fill(0xa1, 16);
const member = fill(0xa2, 16);
const organization = fill(0xb1, 16);
const collection = fill(0xc1, 16);
const personalCollection = fill(0xc2, 16);
const record = fill(0xd1, 16);
const accountVersion = 2;
const collectionVersion = 3;
const personalVersion = 1;
const revision = 5;
const exportKey = fill(0x01, 64);
const recoverySecret = fill(0x02, 20);
const accountKey = fill(0x03, 32);
const sealingSeed = fill(0x04, 32);
const signingSeed = fill(0x05, 32);
const personalKey = fill(0x06, 32);
const collectionKey = fill(0x07, 32);
const recordKey = fill(0x08, 32);
const senderSeed = fill(0x09, 32);
const ephemeral = fill(0x0a, 32);
const content = Buffer.from('{"title":"Synthetic record"}');
const name = 'Пример';

const accountFields = [account, u32(accountVersion)];
const collectionFields = [Buffer.from([2]), organization, collection, u32(collectionVersion)];
const personalFields = [Buffer.from([1]), account, personalCollection, u32(personalVersion)];
const recordFields = [...collectionFields, record, u64(revision)];

const checksum = sha256(context('recoveryCodeChecksum', recoverySecret)).subarray(0, 5);
const recoveryProof = hkdf(recoverySecret, context('deriveRecoveryProof', account));
const sealingPublic = publicBytes(privateKey('x25519', sealingSeed));

const { enc, ciphertext } = hpkeSeal(
  privateKey('x25519', sealingSeed),
  privateKey('x25519', ephemeral),
  context('collectionGrant', ...collectionFields, account, member),
  Buffer.alloc(0),
  collectionKey,
);
const sealed = Buffer.concat([Buffer.from([FORMAT]), enc, ciphertext]);
const grantSignature = crypto.sign(
  null,
  context(
    'collectionGrantSignature',
    ...collectionFields,
    account,
    member,
    sealingPublic,
    sha256(sealed),
  ),
  privateKey('ed25519', senderSeed),
);

const wrappedRecordKey = encrypt(collectionKey, context('recordKey', ...recordFields), recordKey);
const encryptedContent = encrypt(
  recordKey,
  context('recordContent', ...recordFields),
  pad(content),
);
const recordSignature = crypto.sign(
  null,
  context(
    'recordSignature',
    ...recordFields,
    account,
    sha256(wrappedRecordKey),
    sha256(encryptedContent),
  ),
  privateKey('ed25519', signingSeed),
);

const invitation = fill(0xe1, 16);
const email = 'alice@example.com';
const organizationSeed = fill(0x0b, 32);
const managementKey = fill(0x0c, 32);
const invitationSecret = fill(0x0d, 32);
const previousKey = fill(0x0e, 32);
const organizationPublic = publicBytes(privateKey('ed25519', organizationSeed));
const emailHash = sha256(Buffer.from(email));
const identityFields = [
  organization,
  ...accountFields,
  emailHash,
  sealingPublic,
  publicBytes(privateKey('ed25519', signingSeed)),
];

// A key sealed to a public key and signed: HPKE, then Ed25519 over the same fields, the
// public key of the recipient and the hash of what was sealed.
function sealAndSign(purpose, fields, recipientSeed, senderKeySeed, key) {
  const recipient = privateKey('x25519', recipientSeed);
  const result = hpkeSeal(
    recipient,
    privateKey('x25519', ephemeral),
    context(purpose, ...fields),
    Buffer.alloc(0),
    key,
  );
  const all = Buffer.concat([Buffer.from([FORMAT]), result.enc, result.ciphertext]);
  const signature = crypto.sign(
    null,
    context(`${purpose}Signature`, ...fields, publicBytes(recipient), sha256(all)),
    privateKey('ed25519', senderKeySeed),
  );
  return Buffer.concat([all, signature]);
}
const recovery = fill(0xf1, 16);
const recoverySeed = fill(0x0f, 32);
const recoveryFields = [organization, recovery];
const previousRecovery = fill(0xf2, 16);
const previousRecoverySeed = fill(0x1f, 32);
const approvals = 2;
// The trustees in ascending order.
const trusteesHash = sha256(Buffer.concat([account, member]));

// What the `prf` extension of a passkey returns.
const passkeyOutput = fill(0x2f, 32);

const vectors = {
  account: hex(account),
  sender: hex(member),
  organization: hex(organization),
  collection: hex(collection),
  personalCollection: hex(personalCollection),
  record: hex(record),
  accountVersion,
  collectionVersion,
  personalVersion,
  revision,
  exportKey: hex(exportKey),
  recoveryCode: base32(Buffer.concat([recoverySecret, checksum])).replace(/.{5}(?!$)/g, '$&-'),
  recoveryProof: hex(recoveryProof),
  recoveryVerifier: hex(sha256(recoveryProof)),
  accountKeyForUnlock: hex(
    encrypt(
      hkdf(exportKey, context('deriveUnlockKey', account)),
      context('accountKeyForUnlock', ...accountFields),
      accountKey,
    ),
  ),
  accountKeyForRecovery: hex(
    encrypt(
      hkdf(recoverySecret, context('deriveRecoveryKey', account)),
      context('accountKeyForRecovery', ...accountFields),
      accountKey,
    ),
  ),
  sealingPrivateKey: hex(
    encrypt(accountKey, context('sealingPrivateKey', ...accountFields), sealingSeed),
  ),
  sealingPublicKey: hex(sealingPublic),
  signingPrivateKey: hex(
    encrypt(accountKey, context('signingPrivateKey', ...accountFields), signingSeed),
  ),
  signingPublicKey: hex(publicBytes(privateKey('ed25519', signingSeed))),
  personalKey: hex(
    encrypt(
      accountKey,
      context('personalCollectionKey', ...accountFields, ...personalFields),
      personalKey,
    ),
  ),
  personalName: hex(
    encrypt(
      personalKey,
      context('collectionName', ...personalFields, u64(revision)),
      pad(Buffer.from(name)),
    ),
  ),
  name,
  senderPublicKey: hex(publicBytes(privateKey('ed25519', senderSeed))),
  collectionGrant: hex(Buffer.concat([sealed, grantSignature])),
  encryptedRecord: hex(Buffer.concat([wrappedRecordKey, recordSignature, encryptedContent])),
  content: content.toString(),
  invitation: hex(invitation),
  email,
  organizationPublicKey: hex(organizationPublic),
  managementKey: hex(
    encrypt(
      accountKey,
      context(
        'personalCollectionKey',
        ...accountFields,
        Buffer.from([2]),
        organization,
        organization,
        u32(1),
      ),
      managementKey,
    ),
  ),
  organizationSigningKey: hex(
    encrypt(managementKey, context('organizationSigningKey', organization), organizationSeed),
  ),
  organizationPin: hex(
    encrypt(
      accountKey,
      context('organizationPin', ...accountFields, organization),
      organizationPublic,
    ),
  ),
  invitationSecretText: invitationSecret.toString('base64url'),
  invitationSecret: hex(
    encrypt(
      managementKey,
      context('invitationSecret', organization, invitation, emailHash),
      invitationSecret,
    ),
  ),
  invitationAccess: hex(hkdf(invitationSecret, context('deriveInvitationAccess', invitation))),
  invitationVouch: hex(
    hkdf(
      invitationSecret,
      context('invitationVouch', ...identityFields, invitation, organizationPublic),
    ),
  ),
  membershipCertificate: hex(
    crypto.sign(
      null,
      context('membershipCertificate', ...identityFields),
      privateKey('ed25519', organizationSeed),
    ),
  ),
  previousCollectionKey: hex(
    encrypt(collectionKey, context('previousCollectionKey', ...collectionFields), previousKey),
  ),
  previousName: hex(
    encrypt(
      previousKey,
      context('collectionName', ...collectionFields.slice(0, 3), u32(2), u64(revision)),
      pad(Buffer.from(name)),
    ),
  ),
  recovery: hex(recovery),
  recoveryPublicKey: hex(publicBytes(privateKey('x25519', recoverySeed))),
  previousRecovery: hex(previousRecovery),
  previousRecoveryPublicKey: hex(publicBytes(privateKey('x25519', previousRecoverySeed))),
  approvals,
  corporateRecoveryStatement: hex(
    crypto.sign(
      null,
      context(
        'corporateRecoveryStatement',
        ...recoveryFields,
        publicBytes(privateKey('x25519', recoverySeed)),
        trusteesHash,
        Buffer.from([approvals]),
        Buffer.from([1]),
        previousRecovery,
      ),
      privateKey('ed25519', organizationSeed),
    ),
  ),
  trusteeKeyGrant: hex(
    sealAndSign(
      'trusteeKeyGrant',
      [...recoveryFields, account, member],
      sealingSeed,
      senderSeed,
      recoverySeed,
    ),
  ),
  previousRecoveryKey: hex(
    sealAndSign(
      'previousRecoveryKey',
      [...recoveryFields, previousRecovery, member],
      recoverySeed,
      senderSeed,
      previousRecoverySeed,
    ),
  ),
  collectionEscrow: hex(
    sealAndSign(
      'collectionEscrow',
      [...recoveryFields, ...collectionFields, member],
      recoverySeed,
      senderSeed,
      collectionKey,
    ),
  ),
  passkeyOutput: hex(passkeyOutput),
  accountKeyForPasskey: hex(
    encrypt(
      hkdf(passkeyOutput, context('derivePasskeyKey', account)),
      context('accountKeyForPasskey', ...accountFields),
      accountKey,
    ),
  ),
};

const file = new URL('v1.json', import.meta.url);
const json = `${JSON.stringify(vectors, null, 2)}\n`;
if (process.argv.includes('--check')) {
  assert.equal(readFileSync(file, 'utf8').replaceAll('\r\n', '\n'), json);
} else {
  writeFileSync(file, json);
}
