/** Origin of a web address, or null if it is not one. Assumes https without a scheme. */
export function originOf(address: string): string | null {
  const text = address.trim();
  try {
    const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `https://${text}`);
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.origin : null;
  } catch {
    return null;
  }
}

/** Plain http would let anyone on the network replace answers of the server. */
export function serverOrigin(address: string): string | null {
  const origin = originOf(address);
  if (!origin) return null;
  const { protocol, hostname } = new URL(origin);
  const isLocal = hostname === 'localhost' || hostname === '127.0.0.1';
  return protocol === 'https:' || isLocal ? origin : null;
}

/** Match patterns cannot contain a port. */
export function permissionPattern(origin: string): string {
  const { protocol, hostname } = new URL(origin);
  return `${protocol}//${hostname}/*`;
}

/**
 * Whether a record was saved for exactly this origin. Similar addresses, other
 * subdomains, ports or http instead of https never match.
 */
export function belongsTo(record: { urls: string[] }, origin: string): boolean {
  return record.urls.some((url) => originOf(url) === origin);
}
