import { useTranslation } from '@cyphrnex/i18n';
import { useState } from 'react';

/** Copies a value and returns a status message that never contains it. */
export function useCopy() {
  const { t } = useTranslation();
  const [message, setMessage] = useState('');

  async function copy(field: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setMessage(t('field.copied', { field }));
    } catch {
      setMessage(t('field.copyFailed'));
    }
  }

  return { message, copy };
}
