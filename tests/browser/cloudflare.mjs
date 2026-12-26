/**
 * A synthetic Cloudflare that passes records on to the DNS server of the ACME tests.
 * Only for tests.
 */
import { createServer } from 'node:http';

const zone = 'example.test';
const dns = 'http://dns:8055';
const records = new Map();
let known = 0;

async function answer(method, url, body) {
  if (method === 'GET' && url.pathname === '/zones') {
    // Like the real one, it only knows the zone itself and not the names in it.
    return url.searchParams.get('name') === zone ? [{ id: 'zone-1' }] : [];
  }
  if (method === 'POST' && url.pathname === '/zones/zone-1/dns_records') {
    const { type, name, content } = JSON.parse(body);
    if (type !== 'TXT') return null;
    const host = `${name}.`;
    await fetch(`${dns}/set-txt`, {
      method: 'POST',
      body: JSON.stringify({ host, value: content }),
    });
    const id = `record-${(known += 1)}`;
    records.set(id, host);
    return { id };
  }
  const id = url.pathname.split('/').at(-1);
  if (method === 'DELETE' && records.has(id)) {
    await fetch(`${dns}/clear-txt`, {
      method: 'POST',
      body: JSON.stringify({ host: records.get(id) }),
    });
    records.delete(id);
    return { id };
  }
  return null;
}

createServer((request, response) => {
  let body = '';
  request.on('data', (data) => (body += data));
  request.on('end', async () => {
    const url = new URL(request.url, 'http://cloudflare');
    const allowed = request.headers.authorization === 'Bearer synthetic-token';
    // For the test itself.
    const result =
      url.pathname === '/open'
        ? records.size
        : allowed && (await answer(request.method, url, body));
    response.end(JSON.stringify({ success: result !== null && result !== false, result }));
  });
}).listen(8080);
