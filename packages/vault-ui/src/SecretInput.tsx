import { useTranslation } from '@cyphrnex/i18n';
import { IconButton } from '@cyphrnex/ui';
import { useId, useState } from 'react';

interface Props {
  label: string;
  /** Null while a stored value stays unchanged and unseen. */
  value: string | null;
  onChange: (value: string) => void;
  /** Fetches the stored value when someone wants to see it. */
  reveal?: (() => string) | undefined;
  /** Offers a button that fills in a new secret and shows it. */
  generate?: (() => string) | undefined;
  multiline?: boolean;
  autoComplete?: 'current-password' | 'new-password' | 'off';
  required?: boolean;
  hint?: string;
}

export function SecretInput({
  label,
  value,
  onChange,
  reveal,
  generate,
  multiline = false,
  autoComplete = 'off',
  required = false,
  hint,
}: Props) {
  const { t } = useTranslation();
  const id = useId();
  const [visible, setVisible] = useState(false);
  const shared = {
    id,
    autoComplete,
    required,
    spellCheck: false,
    value: value ?? '',
    placeholder: value === null ? t('editor.unchanged') : '',
    'aria-describedby': hint ? `${id}-hint` : undefined,
    onChange: (event: { target: { value: string } }) => {
      onChange(event.target.value);
    },
  };

  return (
    <div className="form-field">
      <label htmlFor={id}>{label}</label>
      <div className="secret-input">
        {multiline ? (
          <textarea {...shared} rows={4} className={visible ? 'mono' : 'mono masked'} />
        ) : (
          <input {...shared} type={visible ? 'text' : 'password'} />
        )}
        {generate && (
          <IconButton
            icon="wand"
            label={t('generator.fill', { field: label })}
            onClick={() => {
              onChange(generate());
              setVisible(true);
            }}
          />
        )}
        <IconButton
          icon={visible ? 'eyeoff' : 'eye'}
          label={t(visible ? 'field.hide' : 'field.reveal', { field: label })}
          onClick={() => {
            if (!visible && value === null && reveal) onChange(reveal());
            setVisible(!visible);
          }}
        />
      </div>
      {hint && (
        <p id={`${id}-hint`} className="hint">
          {hint}
        </p>
      )}
    </div>
  );
}
