/**
 * A synthetic OpenID Connect provider. It runs next to the server, which only accepts
 * unencrypted providers on its own machine, and believes every code. Only for tests.
 */
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { createServer } from 'node:http';

const issuer = 'http://127.0.0.1:9100';
const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');

const answers = {
  'GET /.well-known/openid-configuration': () => ({
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    jwks_uri: `${issuer}/keys`,
    response_types_supported: ['code'],
    subject_types_supported: ['pairwise'],
    id_token_signing_alg_values_supported: ['RS256'],
  }),
  'GET /keys': () => ({
    keys: [{ ...publicKey.export({ format: 'jwk' }), use: 'sig', kid: 'synthetic' }],
  }),
  'POST /token': (body) => {
    const { claims, challenge } = JSON.parse(Buffer.from(body.get('code'), 'base64url'));
    const verifier = createHash('sha256').update(body.get('code_verifier')).digest('base64url');
    if (verifier !== challenge) return { error: 'invalid_grant' };
    const now = Math.floor(Date.now() / 1000);
    const content = { iss: issuer, iat: now, exp: now + 300, ...claims };
    const message = `${encode({ alg: 'RS256', kid: 'synthetic' })}.${encode(content)}`;
    const signature = sign('sha256', Buffer.from(message), privateKey).toString('base64url');
    return {
      access_token: 'synthetic',
      token_type: 'Bearer',
      id_token: `${message}.${signature}`,
    };
  },
};

createServer((request, response) => {
  let body = '';
  request.on('data', (data) => (body += data));
  request.on('end', () => {
    const answer = answers[`${request.method} ${request.url}`];
    const content = answer?.(new URLSearchParams(body)) ?? { error: 'not_found' };
    response.writeHead('error' in content ? 400 : 200, { 'content-type': 'application/json' });
    response.end(JSON.stringify(content));
  });
}).listen(9100, '127.0.0.1');
