import { errorCode, type Accounts, type ProvenIdentity } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { SecretInput } from '@cyphrnex/vault-ui';
import { useId, useState } from 'react';

interface Props {
  accounts: Accounts;
  provider: { id: string; name: string };
  onProven: (identity: ProvenIdentity) => void;
  onCancel: () => void;
}

/** On its own page, so that nobody types the master password here. */
export function DirectorySignIn({ accounts, provider, onProven, onCancel }: Props) {
  const { t } = useTranslation();
  const id = useId();
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit() {
    setBusy(true);
    setError(null);
    try {
      onProven(await accounts.signInToDirectory(provider.id, { name, password }));
    } catch (cause) {
      const code = errorCode(cause);
      setError(t(code === 'invalidCredentials' ? 'welcome.directoryWrong' : `error.${code}`));
      setBusy(false);
    }
  }

  return (
    <form
      className="form"
      onSubmit={(event) => {
        event.preventDefault();
        void submit();
      }}
    >
      <h1>{provider.name}</h1>
      <p className="hint">{t('welcome.directoryHint')}</p>
      <div className="form-field">
        <label htmlFor={id}>{t('welcome.directoryName')}</label>
        <input
          id={id}
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          required
          value={name}
          onChange={(event) => {
            setName(event.target.value);
          }}
        />
      </div>
      <SecretInput
        label={t('welcome.directoryPassword')}
        value={password}
        onChange={setPassword}
        required
      />
      <p className="error" role="alert">
        {error}
      </p>
      <button type="submit" className="primary wide" disabled={busy}>
        {t(busy ? 'common.working' : 'welcome.directorySubmit')}
      </button>
      <button type="button" className="secondary wide" disabled={busy} onClick={onCancel}>
        {t('common.cancel')}
      </button>
    </form>
  );
}
