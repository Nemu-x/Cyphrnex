import { useTranslation } from '@cyphrnex/i18n';

/** Formats times given in seconds since 1970. */
export function useFormat() {
  const { i18n } = useTranslation();
  const format = new Intl.DateTimeFormat(i18n.language, {
    dateStyle: 'medium',
    timeStyle: 'short',
  });
  return { date: (seconds: number) => format.format(seconds * 1000) };
}
