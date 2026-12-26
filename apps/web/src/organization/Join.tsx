import {
  errorCode,
  type ErrorCode,
  type InvitationDetails,
  type OpenVault,
} from '@cyphrnex/api-client';
import { useTranslation } from '@cyphrnex/i18n';
import { useEffect, useId, useState } from 'react';

interface Props {
  vault: OpenVault;
  /** A link that was opened in the browser, or null to paste one. */
  link: string | null;
  onDone: () => void;
  onChanged: () => void;
}

/** Joining needs a question: members see the email address. */
export function Join({ vault, link, onDone, onChanged }: Props) {
  const { t } = useTranslation();
  const id = useId();
  const [text, setText] = useState(link ?? '');
  const [invitation, setInvitation] = useState<InvitationDetails | null>(null);
  const [error, setError] = useState<ErrorCode | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (link === null) return undefined;
    let current = true;
    vault.openInvitation(link).then(
      (found) => {
        if (current) setInvitation(found);
      },
      (cause: unknown) => {
        if (current) setError(errorCode(cause));
      },
    );
    return () => {
      current = false;
    };
  }, [vault, link]);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (cause) {
      setError(errorCode(cause));
    }
    setBusy(false);
  }

  const failure = (
    <p className="error" role="alert">
      {error && t(error === 'notFound' ? 'error.invalidInvitation' : `error.${error}`)}
    </p>
  );

  if (invitation) {
    return (
      <>
        <div className="confirm" role="group" aria-label={t('organization.joinTitle')}>
          <p>
            {t('organization.joinQuestion', {
              name: invitation.name,
              role: t(`role.${invitation.role}`),
            })}{' '}
            {t('organization.joinHint')}
          </p>
          <button
            type="button"
            className="primary"
            disabled={busy}
            onClick={() =>
              void run(async () => {
                await vault.join(text);
                setInvitation(null);
                setText('');
                onDone();
                onChanged();
              })
            }
          >
            {t('organization.joinSubmit')}
          </button>
          <button
            type="button"
            className="secondary"
            onClick={() => {
              setInvitation(null);
              setText('');
              onDone();
            }}
          >
            {t('common.cancel')}
          </button>
        </div>
        {failure}
      </>
    );
  }
  if (link !== null && !error) return null;

  return (
    <>
      <h2>{t('organization.joinTitle')}</h2>
      <form
        className="form"
        aria-label={t('organization.joinTitle')}
        onSubmit={(event) => {
          event.preventDefault();
          void run(async () => {
            setInvitation(await vault.openInvitation(text));
          });
        }}
      >
        <div className="form-field">
          <label htmlFor={id}>{t('organization.joinLink')}</label>
          <input
            id={id}
            type="text"
            autoComplete="off"
            required
            value={text}
            onChange={(event) => {
              setText(event.target.value);
            }}
          />
        </div>
        <button type="submit" className="secondary" disabled={busy}>
          {t('organization.joinSubmit')}
        </button>
      </form>
      {failure}
    </>
  );
}
