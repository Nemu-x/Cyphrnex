import { useTranslation } from '@cyphrnex/i18n';
import { useState } from 'react';
import { copyToClipboard } from './clipboard.ts';

/** Copies a value and returns a status message that never contains it. */
export function useCopy() {
  const { t } = useTranslation();
  const [message, setMessage] = useState('');

  async function copy(field: string, value: string) {
    try {
      await copyToClipboard(value);
      setMessage(t('field.copied', { field }));
    } catch {
      setMessage(t('field.copyFailed'));
    }
  }

  return { message, copy };
}
