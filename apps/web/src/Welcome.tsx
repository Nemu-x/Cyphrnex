import {
  errorCode,
  type Accounts,
  type ErrorCode,
  type InvitationDetails,
  type OpenVault,
  type PendingRecoveryCode,
  type ProvenIdentity,
  type SecondFactor,
  type SetupState,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { Icon } from '@cyphrnex/ui';
import { SecondFactorForm, SecretInput } from '@cyphrnex/vault-ui';
import { useEffect, useId, useState, type ReactNode } from 'react';
import { DirectorySignIn } from './DirectorySignIn.tsx';
import { NewPassword, newPasswordProblem } from './NewPassword.tsx';
import { SaveCode } from './SaveCode.tsx';

/** What the server appends to the address after the visit at the company. */
const returned = '#company=';

type Mode = 'signIn' | 'register' | 'recover';
const modes: Mode[] = ['signIn', 'register', 'recover'];

interface Props {
  accounts: Accounts;
  /** An invitation to an organization that was opened in the browser. */
  link: string | null;
  onOpen: (vault: OpenVault) => void;
}

export function Welcome({ accounts, link, onOpen }: Props) {
  const { t } = useTranslation();
  const id = useId();
  const [mode, setMode] = useState<Mode>('signIn');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [repeated, setRepeated] = useState('');
  const [minLength, setMinLength] = useState(12);
  const [secondFactor, setSecondFactor] = useState<SecondFactor | null>(null);
  const [code, setCode] = useState('');
  const [pending, setPending] = useState<PendingRecoveryCode | null>(null);
  const [notice, setNotice] = useState<'registered' | 'recovered' | null>(null);
  const [error, setError] = useState<ErrorCode | 'passwordsDiffer' | null>(null);
  const [busy, setBusy] = useState(false);
  const [isSetup, setIsSetup] = useState(false);
  const [company, setCompany] = useState<Pick<
    SetupState,
    'companySignInRequired' | 'providers'
  > | null>(null);
  const [identity, setIdentity] = useState<ProvenIdentity | null>(null);
  const [directory, setDirectory] = useState<{ id: string; name: string } | null>(null);
  const [companyFailed, setCompanyFailed] = useState(false);
  const [invitation, setInvitation] = useState<
    (InvitationDetails & { registrationCode: string }) | null
  >(null);

  useEffect(() => {
    let current = true;
    accounts.setup().then(
      ({ needed, minPasswordLength, ...rest }) => {
        if (!current) return;
        setMinLength(minPasswordLength);
        setCompany(rest);
        if (!needed) return;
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

  function proven(found: ProvenIdentity) {
    setIdentity(found);
    setEmail(found.email);
    setMode(found.registers ? 'register' : 'signIn');
  }

  useEffect(() => {
    const { hash, pathname, search } = window.location;
    if (!hash.startsWith(returned)) return;
    window.history.replaceState(null, '', pathname + search);
    // Not cancelled when unmounting: the address tells it only once.
    accounts.provenIdentity().then(proven, () => {
      setCompanyFailed(true);
    });
  }, [accounts]);

  useEffect(() => {
    if (link === null) return undefined;
    let current = true;
    accounts.openInvitation(link).then(
      (found) => {
        if (!current) return;
        setInvitation(found);
        setEmail(found.email);
        setMode(found.registered ? 'signIn' : 'register');
        if (!found.registered) setCode(found.registrationCode);
      },
      (cause: unknown) => {
        if (!current) return;
        const reason = errorCode(cause);
        setError(reason === 'notFound' ? 'invalidInvitation' : reason);
      },
    );
    return () => {
      current = false;
    };
  }, [accounts, link]);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError(null);
    setCompanyFailed(false);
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
      const result = await accounts.signIn(email, password);
      if ('vault' in result) onOpen(result.vault);
      else setSecondFactor(result.secondFactor);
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
    // The invitation contains the code that people would otherwise type.
    setCode(next === 'register' && invitation ? invitation.registrationCode : '');
    setError(null);
  }

  async function visitCompany(provider: string) {
    window.location.assign(await accounts.startCompany(provider));
  }

  // The company vouches for this address, so no code is needed.
  const needsNoCode = identity?.registers === true && mode === 'register';
  const creatingAdministrator = isSetup && mode === 'register';
  const codeLabel = creatingAdministrator
    ? 'welcome.setupCode'
    : mode === 'register'
      ? 'welcome.invitationCode'
      : 'welcome.recoveryCode';

  const companyChoice = mode === 'signIn' &&
    !identity &&
    company !== null &&
    company.providers.length > 0 && (
      <div className="company">
        <p>
          {t(company.companySignInRequired ? 'welcome.companyRequired' : 'welcome.companyOptional')}
          {invitation &&
            company.providers.some((provider) => !provider.directory) &&
            ` ${t('welcome.companyKeepLink')}`}
        </p>
        {company.providers.map(({ id: provider, name, directory: isDirectory }) => (
          <button
            key={provider}
            type="button"
            className="secondary wide"
            disabled={busy}
            onClick={() => {
              setError(null);
              setCompanyFailed(false);
              if (isDirectory) setDirectory({ id: provider, name });
              else void run(() => visitCompany(provider));
            }}
          >
            {t('welcome.companyWith', { name })}
          </button>
        ))}
      </div>
    );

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
              setInvitation(invitation && { ...invitation, registered: true });
              setIdentity(identity && { ...identity, registered: true, registers: false });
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

  if (directory) {
    return (
      <Frame>
        <DirectorySignIn
          accounts={accounts}
          provider={directory}
          onProven={(found) => {
            setDirectory(null);
            proven(found);
          }}
          onCancel={() => {
            setDirectory(null);
          }}
        />
      </Frame>
    );
  }

  if (secondFactor) {
    return (
      <Frame>
        <SecondFactorForm
          factor={secondFactor}
          onOpen={onOpen}
          onCancel={() => {
            secondFactor.cancel();
            setSecondFactor(null);
            leave('signIn');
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
          const problem =
            mode === 'signIn' ? null : newPasswordProblem({ password, repeated }, minLength);
          if (problem) {
            setError(problem);
            return;
          }
          void run(submit);
        }}
      >
        <h1>{t(creatingAdministrator ? 'welcome.setup' : `welcome.${mode}`)}</h1>
        {mode !== 'signIn' && !needsNoCode && (
          <p className="hint">
            {t(creatingAdministrator ? 'welcome.setupHint' : `welcome.${mode}Hint`)}
          </p>
        )}
        {company?.companySignInRequired && companyChoice}
        {invitation && (
          <p role="note">
            {t(
              invitation.registered ? 'organization.invitedSignIn' : 'organization.invitedRegister',
              { name: invitation.name },
            )}
          </p>
        )}
        {identity && (
          <p role="note">
            {t(
              identity.registered
                ? 'welcome.companyProven'
                : identity.registers
                  ? 'welcome.companyRegister'
                  : 'welcome.companyUnknown',
              { name: identity.provider, email: identity.email },
            )}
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
            readOnly={needsNoCode}
            value={email}
            onChange={(event) => {
              setEmail(event.target.value);
            }}
          />
        </div>
        {mode !== 'signIn' && !(mode === 'register' && invitation) && !needsNoCode && (
          <SecretInput key={mode} label={t(codeLabel)} value={code} onChange={setCode} required />
        )}
        {mode === 'signIn' ? (
          <SecretInput
            label={t('welcome.password')}
            value={password}
            onChange={setPassword}
            required
            autoComplete="current-password"
          />
        ) : (
          <NewPassword
            key={`new-password-${mode}`}
            label={t(mode === 'recover' ? 'welcome.newPassword' : 'welcome.password')}
            value={{ password, repeated }}
            minLength={minLength}
            onChange={(next) => {
              setPassword(next.password);
              setRepeated(next.repeated);
            }}
          />
        )}
        <p className="error" role="alert">
          {error ? t(`error.${error}`) : companyFailed && t('welcome.companyFailed')}
        </p>
        <button type="submit" className="primary wide" disabled={busy}>
          {t(busy ? 'common.working' : `welcome.${mode}Submit`)}
        </button>
      </form>
      {!company?.companySignInRequired && companyChoice}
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
