/** Reads a link such as `otpauth://totp/Issuer:account?issuer=Issuer`. */
function parse(link: string): { issuer: string; account: string } | null {
  if (!/^\s*otpauth:/i.test(link)) return null;
  try {
    const { pathname, searchParams } = new URL(link.trim());
    const label = decodeURIComponent(pathname.split('/').at(-1) ?? '');
    const [first = '', ...rest] = label.split(':');
    return {
      issuer: (searchParams.get('issuer') ?? first).trim(),
      account: (rest.length > 0 ? rest.join(':') : first).trim(),
    };
  } catch {
    return null;
  }
}

/** Suggests a title. Empty for anything that is not a link. */
export function otpName(link: string): string {
  return parse(link)?.issuer ?? '';
}

/** Tells several links apart, without their keys. */
export function otpLabel(link: string): string {
  const { issuer = '', account = '' } = parse(link) ?? {};
  return [...new Set([issuer, account])].filter(Boolean).join(' · ') || '–';
}
