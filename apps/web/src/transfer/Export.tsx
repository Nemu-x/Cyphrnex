import { errorCode, type OpenVault } from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { SecretInput, treeOf, useCollectionNames } from '@cyphrnex/vault-ui';
import { useState } from 'react';
import { usePlatform } from '../platform.ts';

/** Saves an encrypted file. Nothing leaves this device otherwise. */
export function Export({ vault }: { vault: OpenVault }) {
  const { t } = useTranslation();
  const { full } = useCollectionNames(vault);
  const collections = vault.collections();
  const [chosen, setChosen] = useState(() =>
    collections.filter(({ organization }) => organization === null).map(({ id }) => id),
  );
  const [passphrase, setPassphrase] = useState('');
  const [repeated, setRepeated] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [status, setStatus] = useState<'working' | 'done' | null>(null);
  const [saved, setSaved] = useState(0);
  const platform = usePlatform();
  const left = vault
    .records()
    .filter((r) => r.deletedAt === null && chosen.includes(r.collection))
    .reduce((sum, { attachments }) => sum + attachments.length, 0);

  async function save() {
    setError('');
    setStatus(null);
    if (passphrase !== repeated) {
      setError(t('export.passphrasesDiffer'));
      return;
    }
    // The file can be attacked without limits, unlike the server.
    if (vault.strength(passphrase) < 3) {
      setError(t('export.passphraseWeak'));
      return;
    }
    setStatus('working');
    try {
      await vault.security.confirm(password);
      const file = await vault.exportRecords(chosen, passphrase);
      const day = new Date().toISOString().slice(0, 10);
      if (!(await platform.save(`cyphrnex-${day}.age`, file.type, file))) {
        setStatus(null);
        return;
      }
      setPassphrase('');
      setRepeated('');
      setPassword('');
      const records = vault.records();
      setSaved(records.filter((r) => r.deletedAt === null && chosen.includes(r.collection)).length);
      setStatus('done');
    } catch (cause) {
      const code = errorCode(cause);
      setError(code === 'passwordTooWeak' ? t('export.passphraseWeak') : t(`error.${code}`));
      setStatus(null);
    }
  }

  return (
    <form
      className="form"
      aria-label={t('export.title')}
      onSubmit={(event) => {
        event.preventDefault();
        void save();
      }}
    >
      <p className="hint">{t('export.hint')}</p>
      {left > 0 && (
        <p className="error" role="status">
          {t('export.files', { count: left })}
        </p>
      )}
      {collections.length > 1 && (
        <fieldset>
          <legend>{t('organization.collections')}</legend>
          {treeOf(collections).map(({ item }) => (
            <label key={item.id} className="choice">
              <input
                type="checkbox"
                checked={chosen.includes(item.id)}
                disabled={!item.exports}
                onChange={(event) => {
                  setChosen(
                    event.target.checked
                      ? [...chosen, item.id]
                      : chosen.filter((id) => id !== item.id),
                  );
                }}
              />
              {full(item)}
            </label>
          ))}
          {collections.some((known) => !known.exports) && (
            <p className="hint">{t('export.refused')}</p>
          )}
        </fieldset>
      )}
      <SecretInput
        label={t('export.passphrase')}
        value={passphrase}
        onChange={setPassphrase}
        required
        autoComplete="new-password"
        hint={t('export.passphraseHint')}
      />
      <SecretInput
        label={t('export.repeat')}
        value={repeated}
        onChange={setRepeated}
        required
        autoComplete="new-password"
      />
      <SecretInput
        label={t('welcome.password')}
        value={password}
        onChange={setPassword}
        required
        autoComplete="current-password"
        hint={t('security.confirmHint')}
      />
      <button
        type="submit"
        className="primary"
        disabled={status === 'working' || chosen.length === 0}
      >
        {t(status === 'working' ? 'common.working' : 'export.save')}
      </button>
      <p className="error" role="alert">
        {error}
      </p>
      <p className="message" role="status">
        {status === 'done' && `${t('export.count', { count: saved })} ${t('export.done')}`}
      </p>
      {status === 'done' && vault.rejected > 0 && (
        <p className="error" role="alert">
          {t('export.incomplete', { count: vault.rejected })}
        </p>
      )}
    </form>
  );
}
