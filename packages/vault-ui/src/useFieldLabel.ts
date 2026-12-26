import { useTranslation } from '@cyphrnex/i18n';
import { isKnownField } from './kinds.ts';

/** Translates well-known field names. Custom names are shown as entered. */
export function useFieldLabel() {
  const { t } = useTranslation();
  return (name: string) => (isKnownField(name) ? t(`field.${name}`) : name);
}
