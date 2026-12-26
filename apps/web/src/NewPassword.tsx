import { useTranslation } from '@cyphrnex/i18n';
import { SecretInput } from '@cyphrnex/vault-ui';

export interface NewPasswordValue {
  password: string;
  repeated: string;
}

/** Checked here because the server never sees a master password. */
export function newPasswordProblem({ password, repeated }: NewPasswordValue, minLength: number) {
  if (Array.from(password).length < minLength) return 'passwordTooShort';
  return password === repeated ? null : 'passwordsDiffer';
}

interface Props {
  label: string;
  value: NewPasswordValue;
  minLength: number;
  onChange: (value: NewPasswordValue) => void;
}

export function NewPassword({ label, value, minLength, onChange }: Props) {
  const { t } = useTranslation();
  return (
    <>
      <SecretInput
        label={label}
        value={value.password}
        onChange={(password) => {
          onChange({ ...value, password });
        }}
        required
        autoComplete="new-password"
        hint={t('welcome.passwordHint', { count: minLength })}
      />
      <SecretInput
        label={t('welcome.repeatPassword')}
        value={value.repeated}
        onChange={(repeated) => {
          onChange({ ...value, repeated });
        }}
        required
        autoComplete="new-password"
      />
    </>
  );
}
