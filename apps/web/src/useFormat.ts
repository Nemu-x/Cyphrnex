import { useTranslation } from '@cyphrnex/i18n';

/** Formats times given in seconds since 1970. */
export function useFormat() {
  const { i18n } = useTranslation();
  const format = new Intl.DateTimeFormat(i18n.language, {
    dateStyle: 'medium',
    timeStyle: 'short',
  });
  const units = ['byte', 'kilobyte', 'megabyte'] as const;
  /** A length in bytes, like people expect it from their system. */
  function size(bytes: number) {
    const step = bytes < 1024 ? 0 : bytes < 1024 * 1024 ? 1 : 2;
    return new Intl.NumberFormat(i18n.language, {
      style: 'unit',
      unit: units[step],
      unitDisplay: step === 0 ? 'long' : 'short',
      maximumFractionDigits: step,
    }).format(bytes / 1024 ** step);
  }
  return { size, date: (seconds: number) => format.format(seconds * 1000) };
}
