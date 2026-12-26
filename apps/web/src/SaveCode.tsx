import type { ErrorCode, PendingRecoveryCode } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useCopy } from '@cyphrnex/vault-ui';
import { useId, useState } from 'react';

interface SaveCodeProps {
  pending: PendingRecoveryCode;
  busy: boolean;
  error: ErrorCode | null;
  onConfirm: () => void;
  onCancel: () => void;
}

/** Nothing is stored until the person proves that the code was saved. */
export function SaveCode({ pending, busy, error, onConfirm, onCancel }: SaveCodeProps) {
  const { t } = useTranslation();
  const id = useId();
  const { message, copy } = useCopy();
  const [typed, setTyped] = useState('');
  const [mismatch, setMismatch] = useState(false);
  const lastGroup = pending.code.split('-').at(-1);

  return (
    <form
      className="form"
      onSubmit={(event) => {
        event.preventDefault();
        const matches = typed.trim().toUpperCase() === lastGroup;
        setMismatch(!matches);
        if (matches) onConfirm();
      }}
    >
      <h1>{t('welcome.saveCode')}</h1>
      <p>{t('welcome.saveCodeHint')}</p>
      <output className="recovery-code mono">{pending.code}</output>
      <button
        type="button"
        className="secondary"
        onClick={() => {
          void copy(t('welcome.recoveryCode'), pending.code);
        }}
      >
        {t('field.copy', { field: t('welcome.recoveryCode') })}
      </button>
      <p className="message" role="status">
        {message}
      </p>
      <div className="form-field">
        <label htmlFor={`${id}-check`}>{t('welcome.lastGroup')}</label>
        <input
          id={`${id}-check`}
          type="text"
          className="mono"
          autoComplete="off"
          spellCheck={false}
          required
          value={typed}
          onChange={(event) => {
            setTyped(event.target.value);
          }}
        />
      </div>
      <p className="error" role="alert">
        {mismatch ? t('error.codeMismatch') : error && t(`error.${error}`)}
      </p>
      <div className="form-actions">
        <button type="submit" className="primary" disabled={busy}>
          {t('welcome.codeSaved')}
        </button>
        <button type="button" className="secondary" onClick={onCancel}>
          {t('common.cancel')}
        </button>
      </div>
    </form>
  );
}
