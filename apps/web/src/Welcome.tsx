import {
  errorCode,
  type Accounts,
  type ErrorCode,
  type OpenVault,
  type PendingRecoveryCode,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { Icon } from '@cyphrnex/ui';
import { SecretInput, useCopy } from '@cyphrnex/vault-ui';
import { useEffect, useId, useState, type ReactNode } from 'react';

type Mode = 'signIn' | 'register' | 'recover';
const modes: Mode[] = ['signIn', 'register', 'recover'];

interface Props {
  accounts: Accounts;
  onOpen: (vault: OpenVault) => void;
}

export function Welcome({ accounts, onOpen }: Props) {
  const { t } = useTranslation();
  const id = useId();
  const [mode, setMode] = useState<Mode>('signIn');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [repeated, setRepeated] = useState('');
  const [code, setCode] = useState('');
  const [pending, setPending] = useState<PendingRecoveryCode | null>(null);
  const [notice, setNotice] = useState<'registered' | 'recovered' | null>(null);
  const [error, setError] = useState<ErrorCode | 'passwordsDiffer' | null>(null);
  const [busy, setBusy] = useState(false);
  const [isSetup, setIsSetup] = useState(false);

  useEffect(() => {
    let current = true;
    accounts.setupNeeded().then(
      (needed) => {
        if (!current || !needed) return;
        setIsSetup(true);
        setMode('register');
      },
      // Offline, or an unreachable server: signing in then shows the reason.
      () => undefined,
    );
    return () => {
      current = false;
    };
  }, [accounts]);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await action();
    } catch (cause) {
      setError(errorCode(cause));
    }
    setBusy(false);
  }

  async function submit() {
    if (mode === 'signIn') {
      onOpen(await accounts.signIn(email, password));
    } else if (mode === 'register') {
      const vaultName = t('vault.personal');
      setPending(await accounts.register({ email, password, registrationCode: code, vaultName }));
    } else {
      setPending(await accounts.recover({ email, password, code }));
    }
  }

  function leave(next: Mode) {
    setMode(next);
    setPassword('');
    setRepeated('');
    setCode('');
    setError(null);
  }

  const creatingAdministrator = isSetup && mode === 'register';
  const codeLabel = creatingAdministrator
    ? 'welcome.setupCode'
    : mode === 'register'
      ? 'welcome.invitationCode'
      : 'welcome.recoveryCode';

  if (pending) {
    return (
      <Frame>
        <SaveCode
          pending={pending}
          busy={busy}
          error={error && error !== 'passwordsDiffer' ? error : null}
          onConfirm={() => {
            void run(async () => {
              await pending.confirm();
              setPending(null);
              setIsSetup(false);
              leave('signIn');
              setNotice(mode === 'register' ? 'registered' : 'recovered');
            });
          }}
          onCancel={() => {
            setPending(null);
            leave(mode);
          }}
        />
      </Frame>
    );
  }

  return (
    <Frame>
      <form
        className="form"
        onSubmit={(event) => {
          event.preventDefault();
          if (mode !== 'signIn' && password !== repeated) {
            setError('passwordsDiffer');
            return;
          }
          void run(submit);
        }}
      >
        <h1>{t(creatingAdministrator ? 'welcome.setup' : `welcome.${mode}`)}</h1>
        {mode !== 'signIn' && (
          <p className="hint">
            {t(creatingAdministrator ? 'welcome.setupHint' : `welcome.${mode}Hint`)}
          </p>
        )}
        <p className="message" role="status">
          {notice && t(`welcome.${notice}`)}
        </p>
        <div className="form-field">
          <label htmlFor={`${id}-email`}>{t('field.email')}</label>
          <input
            id={`${id}-email`}
            type="email"
            autoComplete="username"
            required
            value={email}
            onChange={(event) => {
              setEmail(event.target.value);
            }}
          />
        </div>
        {mode !== 'signIn' && (
          <SecretInput key={mode} label={t(codeLabel)} value={code} onChange={setCode} required />
        )}
        <SecretInput
          key={`password-${mode}`}
          label={t(mode === 'recover' ? 'welcome.newPassword' : 'welcome.password')}
          value={password}
          onChange={setPassword}
          required
          autoComplete={mode === 'signIn' ? 'current-password' : 'new-password'}
          {...(mode === 'signIn' ? {} : { hint: t('welcome.passwordHint') })}
        />
        {mode !== 'signIn' && (
          <SecretInput
            key={`repeated-${mode}`}
            label={t('welcome.repeatPassword')}
            value={repeated}
            onChange={setRepeated}
            required
            autoComplete="new-password"
          />
        )}
        <p className="error" role="alert">
          {error && t(`error.${error}`)}
        </p>
        <button type="submit" className="primary wide" disabled={busy}>
          {t(busy ? 'common.working' : `welcome.${mode}Submit`)}
        </button>
      </form>
      <div className="welcome-links">
        {modes
          .filter((other) => other !== mode)
          .map((other) => (
            <button
              key={other}
              type="button"
              className="link"
              disabled={busy}
              onClick={() => {
                setNotice(null);
                leave(other);
              }}
            >
              {t(`welcome.${other}Link`)}
            </button>
          ))}
      </div>
    </Frame>
  );
}

function Frame({ children }: { children: ReactNode }) {
  return (
    <main className="welcome">
      <div className="brand">
        <Icon name="shield" />
        cyphrnex
      </div>
      {children}
    </main>
  );
}

interface SaveCodeProps {
  pending: PendingRecoveryCode;
  busy: boolean;
  error: ErrorCode | null;
  onConfirm: () => void;
  onCancel: () => void;
}

/** Nothing is stored until the person proves that the code was saved. */
function SaveCode({ pending, busy, error, onConfirm, onCancel }: SaveCodeProps) {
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
