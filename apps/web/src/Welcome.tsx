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
import { ConnectionCodeField, SecondFactorForm, SecretInput } from '@cyphrnex/vault-ui';
import { useEffect, useId, useState, type ReactNode } from 'react';
import { DirectorySignIn } from './DirectorySignIn.tsx';
import { NewPassword, newPasswordProblem } from './NewPassword.tsx';
import { usePlatform } from './platform.ts';
import { SaveCode } from './SaveCode.tsx';

/** What the server appends to the address after the visit at the company. */
const returned = '#company=';

type Mode = 'signIn' | 'register' | 'recover';
const modes: Mode[] = ['signIn', 'register', 'recover'];

interface Props {
  accounts: Accounts;
  /** An invitation to an organization that was opened in the browser. */
  link: string | null;
  /** Whether a locked vault could not be opened again, because its session is over. */
  expired?: boolean;
  onOpen: (vault: OpenVault) => void;
}

export function Welcome({ accounts, link, expired = false, onOpen }: Props) {
  const { server, desktop } = usePlatform();
  const { t } = useTranslation();
  const id = useId();
  const [mode, setMode] = useState<Mode>('signIn');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [repeated, setRepeated] = useState('');
  const [minLength, setMinLength] = useState(12);
  const [secondFactor, setSecondFactor] = useState<SecondFactor | null>(null);
  const [code, setCode] = useState('');
  /** Instead of the second factor or the company account. Null while nobody needs it. */
  const [connectionCode, setConnectionCode] = useState<string | null>(null);
  const [pending, setPending] = useState<PendingRecoveryCode | null>(null);
  const [notice, setNotice] = useState<'registered' | 'recovered' | null>(null);
  const [error, setError] = useState<ErrorCode | 'passwordsDiffer' | null>(null);
  const [busy, setBusy] = useState(false);
  const [isSetup, setIsSetup] = useState(false);
  const [company, setCompany] = useState<Pick<
    SetupState,
    'companySignInRequired' | 'providers'
  > | null>(null);
  /** Whether the server has answered, or cannot. Until then nobody knows which form is needed. */
  const [asked, setAsked] = useState(false);
  /** Administrators can always sign in with a local account, whatever the rule says. */
  const [asAdministrator, setAsAdministrator] = useState(false);
  const [identity, setIdentity] = useState<ProvenIdentity | null>(null);
  const [directory, setDirectory] = useState<{ id: string; name: string } | null>(null);
  const [companyFailed, setCompanyFailed] = useState(false);
  const [invitation, setInvitation] = useState<
    (InvitationDetails & { registrationCode: string }) | null
  >(null);
  /** The link whose answer arrived. Until then nobody knows which form is needed. */
  const [openedLink, setOpenedLink] = useState<string | null>(null);

  useEffect(() => {
    let current = true;
    accounts.setup().then(
      ({ needed, minPasswordLength, ...rest }) => {
        if (!current) return;
        setMinLength(minPasswordLength);
        setCompany(rest);
        setAsked(true);
        if (rest.companySignInRequired && desktop) setConnectionCode((known) => known ?? '');
        if (!needed) return;
        setIsSetup(true);
        setMode('register');
      },
      // Offline, or an unreachable server: signing in then shows the reason.
      () => {
        if (current) setAsked(true);
      },
    );
    return () => {
      current = false;
    };
  }, [accounts, desktop]);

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
        setOpenedLink(link);
        setInvitation(found);
        setEmail(found.email);
        setMode(found.registered ? 'signIn' : 'register');
        if (!found.registered) setCode(found.registrationCode);
      },
      (cause: unknown) => {
        if (!current) return;
        setOpenedLink(link);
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
      const result = await accounts.signIn(email, password, connectionCode?.trim() || undefined);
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

  /** The company vouched for the person, and the passkey opens the vault. */
  const byPasskey = identity?.passkey === true && identity.registered && mode === 'signIn';

  // Its answer comes back to a browser. The desktop application needs a code instead.
  const providers = !desktop && mode === 'signIn' && !identity ? (company?.providers ?? []) : [];
  const companyRule = company?.companySignInRequired === true && providers.length > 0;
  /** The server refuses everybody else without it, so the form would only mislead. */
  const companyOnly = companyRule && !asAdministrator;
  const companyChoice = company !== null &&
    providers.length > 0 &&
    !(companyRule && asAdministrator) && (
      <div className="company">
        <p>
          {t(company.companySignInRequired ? 'welcome.companyRequired' : 'welcome.companyOptional')}
          {invitation &&
            providers.some((provider) => !provider.directory) &&
            ` ${t('welcome.companyKeepLink')}`}
        </p>
        {providers.map(({ id: provider, name, directory: isDirectory }) => (
          <button
            key={provider}
            type="button"
            className={companyOnly ? 'primary wide' : 'secondary wide'}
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

  // Another form in the middle of typing would lose what was typed.
  if ((!asked && !desktop) || (link !== openedLink && link !== null)) {
    return (
      <Frame>
        <p role="status">{t('common.working')}</p>
      </Frame>
    );
  }

  const invited = invitation && (
    <p role="note">
      {t(invitation.registered ? 'organization.invitedSignIn' : 'organization.invitedRegister', {
        name: invitation.name,
      })}
    </p>
  );
  const status = (
    <p className="message" role="status">
      {notice ? t(`welcome.${notice}`) : expired && t('locked.sessionEnded')}
    </p>
  );
  const problem = (
    <p className="error" role="alert">
      {error
        ? t(
            desktop && error === 'companySignInRequired'
              ? 'connection.companyNeeded'
              : connectionCode && error === 'wrongCode'
                ? 'connection.wrong'
                : `error.${error}`,
          )
        : companyFailed && t('welcome.companyFailed')}
    </p>
  );
  const title = creatingAdministrator
    ? 'welcome.setup'
    : companyRule && asAdministrator
      ? 'welcome.administrator'
      : (`welcome.${mode}` as const);

  return (
    <Frame>
      {companyOnly ? (
        <div className="form">
          <h1>{t(title)}</h1>
          {invited}
          {status}
          {companyChoice}
          {problem}
        </div>
      ) : (
        <form
          className="form"
          onSubmit={(event) => {
            event.preventDefault();
            const mistake =
              mode === 'signIn' ? null : newPasswordProblem({ password, repeated }, minLength);
            if (mistake) {
              setError(mistake);
              return;
            }
            void run(submit);
          }}
        >
          <h1>{t(title)}</h1>
          {companyRule && <p className="hint">{t('welcome.administratorHint')}</p>}
          {mode !== 'signIn' && !needsNoCode && (
            <p className="hint">
              {t(creatingAdministrator ? 'welcome.setupHint' : `welcome.${mode}Hint`)}
            </p>
          )}
          {invited}
          {identity && (
            <p role="note">
              {t(
                byPasskey
                  ? 'welcome.companyPasskey'
                  : identity.registered
                    ? 'welcome.companyProven'
                    : identity.registers
                      ? 'welcome.companyRegister'
                      : 'welcome.companyUnknown',
                { name: identity.provider, email: identity.email },
              )}
            </p>
          )}
          {desktop && <p className="hint">{server}</p>}
          {status}
          {byPasskey && (
            <>
              <button
                type="button"
                className="primary wide"
                disabled={busy}
                onClick={() =>
                  void run(async () => {
                    onOpen(await accounts.signInWithPasskey());
                  })
                }
              >
                {t('welcome.passkey')}
              </button>
              <p className="hint">{t('welcome.passkeyElse')}</p>
            </>
          )}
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
          {desktop && mode === 'signIn' && (
            <ConnectionCodeField value={connectionCode} onChange={setConnectionCode} />
          )}
          {problem}
          <button
            type="submit"
            className={`${byPasskey ? 'secondary' : 'primary'} wide`}
            disabled={busy}
          >
            {t(busy ? 'common.working' : `welcome.${mode}Submit`)}
          </button>
        </form>
      )}
      {!companyOnly && companyChoice}
      <div className="welcome-links">
        {companyRule && (
          <button
            type="button"
            className="link"
            disabled={busy}
            onClick={() => {
              setNotice(null);
              setAsAdministrator(!asAdministrator);
              leave('signIn');
            }}
          >
            {t(asAdministrator ? 'welcome.companyLink' : 'welcome.administratorLink')}
          </button>
        )}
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
        {desktop && (
          <>
            <button type="button" className="link" onClick={desktop.openWebVault}>
              {t('desktop.openWeb')}
            </button>
            <button type="button" className="link" disabled={busy} onClick={desktop.changeServer}>
              {t('extension.changeServer')}
            </button>
          </>
        )}
      </div>
    </Frame>
  );
}

export function Frame({ children }: { children: ReactNode }) {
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
