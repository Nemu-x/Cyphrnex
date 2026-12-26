import {
  errorCode,
  type AccountSecurity,
  type Administration,
  type ErrorCode,
  type IdentityProvider,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { SecretInput } from '@cyphrnex/vault-ui';
import { useCallback, useEffect, useId, useState } from 'react';
import { useConfirmed } from './useConfirmed.tsx';
import { usePlatform } from './platform.ts';

interface Props {
  server: Administration;
  security: AccountSecurity;
}

const texts = ['name', 'issuer', 'clientId'] as const;
/** People of Active Directory. Other directories need another one. */
const defaultFilter = '(&(objectCategory=person)(objectClass=user))';
const choices = ['trustsEmail', 'registers', 'enabled'] as const;

function newProvider(): IdentityProvider {
  return {
    id: crypto.randomUUID(),
    name: '',
    issuer: '',
    clientId: '',
    directory: null,
    domains: [],
    trustsEmail: false,
    registers: false,
    enabled: true,
  };
}

/** Where people of the company prove who they are. */
export function Providers({ server, security }: Props) {
  const { t } = useTranslation();
  const [providers, setProviders] = useState<IdentityProvider[]>([]);
  const [editing, setEditing] = useState<IdentityProvider | null>(null);
  const [saved, setSaved] = useState<'saved' | 'savedOff' | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);
  const confirmed = useConfirmed(security);

  const load = useCallback(
    () =>
      server.providers().then(setProviders, (cause: unknown) => {
        setError(errorCode(cause));
      }),
    [server],
  );
  useEffect(() => {
    void load();
  }, [load]);

  return (
    <>
      <h2>{t('providers.title')}</h2>
      <p className="hint">{t('providers.hint')}</p>
      <p className="error" role="alert">
        {error && t(`error.${error}`)}
      </p>
      {providers.length > 0 && (
        <ul>
          {providers.map((provider) => (
            <li key={provider.id}>
              <span className="entry-text">
                <b>{provider.name}</b>
                <span>
                  {[provider.domains.join(', '), !provider.enabled && t('providers.off')]
                    .filter(Boolean)
                    .join(' · ')}
                </span>
              </span>
              <button
                type="button"
                className="secondary"
                aria-label={`${t('providers.change')}: ${provider.name}`}
                onClick={() => {
                  setSaved(null);
                  setEditing(provider);
                }}
              >
                {t('providers.change')}
              </button>
              <button
                type="button"
                className="secondary"
                aria-label={`${t('providers.remove')}: ${provider.name}`}
                onClick={() => {
                  setSaved(null);
                  setEditing(null);
                  void confirmed.run(async () => {
                    await server.removeProvider(provider.id);
                    await load();
                  });
                }}
              >
                {t('providers.remove')}
              </button>
            </li>
          ))}
        </ul>
      )}
      {editing ? (
        <ProviderForm
          // The key resets the inputs when another provider is opened.
          key={editing.id}
          provider={editing}
          isNew={!providers.some(({ id }) => id === editing.id)}
          busy={confirmed.busy}
          onSave={(provider) =>
            void confirmed.run(async () => {
              await server.saveProvider(provider);
              setSaved(provider.enabled ? 'saved' : 'savedOff');
              setEditing(null);
              await load();
            })
          }
          onCancel={() => {
            setEditing(null);
          }}
        />
      ) : (
        <button
          type="button"
          className="secondary"
          onClick={() => {
            setSaved(null);
            setEditing(newProvider());
          }}
        >
          {t('providers.add')}
        </button>
      )}
      {confirmed.status}
      <p className="message" role="status">
        {saved && t(`providers.${saved}`)}
      </p>
    </>
  );
}

function ProviderForm({
  provider,
  isNew,
  busy,
  onSave,
  onCancel,
}: {
  provider: IdentityProvider;
  isNew: boolean;
  busy: boolean;
  onSave: (provider: IdentityProvider & { clientSecret: string | null }) => void;
  onCancel: () => void;
}) {
  const { t } = useTranslation();
  const { server: origin } = usePlatform();
  const id = useId();
  const [values, setValues] = useState(provider);
  const [domains, setDomains] = useState(provider.domains.join(' '));
  // Null: the stored secret stays. It is never shown.
  const [clientSecret, setClientSecret] = useState<string | null>(isNew ? '' : null);

  const { directory } = values;

  function changeKind(isDirectory: boolean) {
    setValues({
      ...values,
      // A directory never says that addresses are verified.
      trustsEmail: isDirectory,
      directory: isDirectory ? { base: '', filter: defaultFilter, disables: true } : null,
    });
  }

  return (
    <form
      className="form"
      aria-label={t('providers.title')}
      onSubmit={(event) => {
        event.preventDefault();
        onSave({
          ...values,
          issuer: values.issuer.trim(),
          domains: domains.split(/[\s,;]+/).filter(Boolean),
          clientSecret: clientSecret === '' ? null : clientSecret,
        });
      }}
    >
      {isNew && (
        <div className="form-field">
          <label htmlFor={`${id}-kind`}>{t('providers.kind')}</label>
          <select
            id={`${id}-kind`}
            value={directory ? 'directory' : 'openid'}
            onChange={(event) => {
              changeKind(event.target.value === 'directory');
            }}
          >
            <option value="openid">{t('providers.openid')}</option>
            <option value="directory">{t('providers.directory')}</option>
          </select>
        </div>
      )}
      {!directory && (
        <p>
          {t('providers.callback', {
            address: `${origin}/api/auth/company/${provider.id}/callback`,
          })}
        </p>
      )}
      {texts.map((name) => (
        <div key={name} className="form-field">
          <label htmlFor={`${id}-${name}`}>
            {t(
              directory && name === 'issuer'
                ? 'providers.directoryIssuer'
                : directory && name === 'clientId'
                  ? 'providers.directoryClientId'
                  : `providers.${name}`,
            )}
          </label>
          <input
            id={`${id}-${name}`}
            type={name === 'issuer' ? 'url' : 'text'}
            autoComplete="off"
            required
            aria-describedby={name === 'issuer' ? `${id}-hint` : undefined}
            value={values[name]}
            onChange={(event) => {
              setValues({ ...values, [name]: event.target.value });
            }}
          />
          {name === 'issuer' && (
            <p id={`${id}-hint`} className="hint">
              {t(directory ? 'providers.directoryIssuerHint' : 'providers.issuerHint')}
            </p>
          )}
        </div>
      ))}
      <SecretInput
        label={t(directory ? 'providers.directoryClientSecret' : 'providers.clientSecret')}
        value={clientSecret}
        onChange={setClientSecret}
        required={isNew}
      />
      {directory &&
        (['base', 'filter'] as const).map((name) => (
          <div key={name} className="form-field">
            <label htmlFor={`${id}-${name}`}>{t(`providers.${name}`)}</label>
            <input
              id={`${id}-${name}`}
              autoComplete="off"
              spellCheck={false}
              required
              value={directory[name]}
              onChange={(event) => {
                setValues({ ...values, directory: { ...directory, [name]: event.target.value } });
              }}
            />
          </div>
        ))}
      <div className="form-field">
        <label htmlFor={`${id}-domains`}>{t('providers.domains')}</label>
        <input
          id={`${id}-domains`}
          autoComplete="off"
          required
          value={domains}
          onChange={(event) => {
            setDomains(event.target.value);
          }}
        />
      </div>
      {directory && (
        <label className="choice">
          <input
            type="checkbox"
            checked={directory.disables}
            onChange={(event) => {
              setValues({
                ...values,
                directory: { ...directory, disables: event.target.checked },
              });
            }}
          />
          {t('providers.disables')}
        </label>
      )}
      {choices.map((name) => (
        <label key={name} className="choice">
          <input
            type="checkbox"
            checked={values[name]}
            onChange={(event) => {
              setValues({ ...values, [name]: event.target.checked });
            }}
          />
          {t(`providers.${name}`)}
        </label>
      ))}
      <button type="submit" className="primary" disabled={busy}>
        {t('common.save')}
      </button>
      <button type="button" className="secondary" disabled={busy} onClick={onCancel}>
        {t('common.cancel')}
      </button>
    </form>
  );
}
