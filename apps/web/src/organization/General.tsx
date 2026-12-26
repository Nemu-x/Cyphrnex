import { useTranslation } from '@cyphrnex/i18n';
import { useId, useState } from 'react';
import { useConfirmed } from '../useConfirmed.tsx';
import type { SectionProps } from './Organizations.tsx';
import { Question } from './Question.tsx';

export function General({ vault, organization, server, onChanged }: SectionProps) {
  const { t } = useTranslation();
  const id = useId();
  const [name, setName] = useState(organization.name);
  const [asking, setAsking] = useState<'leave' | 'remove' | null>(null);
  const { run, busy, status } = useConfirmed(vault.security);
  const administers = organization.role === 'administrator' || organization.role === 'owner';

  function perform(action: () => Promise<void>) {
    setAsking(null);
    void run(async () => {
      await action();
      await onChanged();
    });
  }

  return (
    <>
      {administers && (
        <form
          className="form"
          onSubmit={(event) => {
            event.preventDefault();
            perform(() => server.rename(name));
          }}
        >
          <div className="form-field">
            <label htmlFor={id}>{t('organization.rename')}</label>
            <input
              id={id}
              type="text"
              autoComplete="off"
              required
              maxLength={100}
              value={name}
              onChange={(event) => {
                setName(event.target.value);
              }}
            />
          </div>
          <button type="submit" className="secondary" disabled={busy}>
            {t('organization.renameSubmit')}
          </button>
        </form>
      )}
      {asking === 'leave' && (
        <Question
          text={t('organization.leaveQuestion')}
          label={t('organization.leave')}
          onCancel={() => {
            setAsking(null);
          }}
          onConfirm={() => {
            perform(() => server.removeMember(vault.account));
          }}
        />
      )}
      {asking === 'remove' && (
        <Question
          text={t('organization.removeOrganizationQuestion', { name: organization.name })}
          label={t('organization.remove')}
          onCancel={() => {
            setAsking(null);
          }}
          onConfirm={() => {
            perform(() => server.remove());
          }}
        />
      )}
      {asking === null && (
        <div className="form-actions">
          <button
            type="button"
            className="secondary"
            disabled={busy}
            onClick={() => {
              setAsking('leave');
            }}
          >
            {t('organization.leave')}
          </button>
          {organization.role === 'owner' && (
            <button
              type="button"
              className="danger"
              disabled={busy}
              onClick={() => {
                setAsking('remove');
              }}
            >
              {t('organization.remove')}
            </button>
          )}
        </div>
      )}
      {status}
    </>
  );
}
