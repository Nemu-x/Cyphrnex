import { useTranslation } from '@cyphrnex/i18n';
import { useId } from 'react';

interface Props {
  /** Null while nobody needs it. */
  value: string | null;
  onChange: (value: string) => void;
}

/** For clients that cannot use passkeys or visit the company, see ADR 0016. */
export function ConnectionCodeField({ value, onChange }: Props) {
  const { t } = useTranslation();
  const id = useId();
  if (value === null) {
    return (
      <button
        type="button"
        className="link block"
        onClick={() => {
          onChange('');
        }}
      >
        {t('connection.use')}
      </button>
    );
  }
  return (
    <div className="form-field">
      <label htmlFor={id}>{t('connection.enter')}</label>
      <input
        id={id}
        type="text"
        className="mono"
        autoComplete="off"
        autoCapitalize="characters"
        spellCheck={false}
        aria-describedby={`${id}-hint`}
        value={value}
        onChange={(event) => {
          onChange(event.target.value);
        }}
      />
      <p id={`${id}-hint`} className="hint">
        {t('connection.enterHint')}
      </p>
    </div>
  );
}
