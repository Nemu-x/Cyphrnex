import type { OpenVault } from '@cyphrnex/api-client';
import { isLanguageId, languages, useTranslation } from '@cyphrnex/i18n';
import { themes, type ThemeId } from '@cyphrnex/themes';
import { usePlatform } from './platform.ts';
import { clipboardChoices, lockChoices, saveLanguage } from './preferences.ts';
import { Card, Columns } from './Card.tsx';
import { Security } from './Security.tsx';

const SOURCE_URL = 'https://github.com/Nemu-x/Cyphrnex';

/** Choices that are remembered on this device. */
export interface Preferences {
  theme: ThemeId;
  setTheme: (theme: ThemeId) => void;
  lockMinutes: number;
  setLockMinutes: (minutes: number) => void;
  clipboardSeconds: number;
  setClipboardSeconds: (seconds: number) => void;
}

interface Props {
  vault: OpenVault;
  preferences: Preferences;
  onOpenOrganizations: () => void;
  onOpenReport: () => void;
  onOpenTransfer: () => void;
  onOpenTrash: () => void;
  /** Every session of the account has ended. */
  onSignedOut: () => void;
}

export function Settings({
  vault,
  preferences,
  onOpenOrganizations,
  onOpenReport,
  onOpenTransfer,
  onOpenTrash,
  onSignedOut,
}: Props) {
  const { t, i18n } = useTranslation();
  const { desktop } = usePlatform();
  const { maxLockMinutes } = vault.policies;
  const allowed = [
    ...lockChoices.filter((minutes) => minutes < maxLockMinutes),
    Math.min(maxLockMinutes, 480),
  ];
  return (
    <main className="settings">
      <h1>{t('settings.title')}</h1>
      <p>{t('settings.signedInAs', { email: vault.email })}</p>
      <div className="form-actions page-links">
        <button type="button" className="secondary" onClick={onOpenOrganizations}>
          {t('organization.title')}
        </button>
        <button type="button" className="secondary" onClick={onOpenReport}>
          {t('report.title')}
        </button>
        <button type="button" className="secondary" onClick={onOpenTransfer}>
          {t('transfer.title')}
        </button>
        <button type="button" className="secondary" onClick={onOpenTrash}>
          {t('nav.trash')}
        </button>
      </div>
      <Columns>
        <fieldset>
          <legend>{t('settings.theme')}</legend>
          {themes.map(({ id, name }) => (
            <label key={id} className="choice">
              <input
                type="radio"
                name="theme"
                checked={preferences.theme === id}
                onChange={() => {
                  preferences.setTheme(id);
                }}
              />
              {name}
            </label>
          ))}
        </fieldset>
        <Card>
          <label className="select">
            {t('settings.language')}
            <select
              value={i18n.language}
              onChange={(event) => {
                const language = event.target.value;
                if (!isLanguageId(language)) return;
                saveLanguage(language);
                void i18n.changeLanguage(language);
              }}
            >
              {languages.map(({ id, name }) => (
                <option key={id} value={id} lang={id}>
                  {name}
                </option>
              ))}
            </select>
          </label>
          <label className="select">
            {t('settings.lockAfter')}
            <select
              value={Math.min(preferences.lockMinutes, maxLockMinutes)}
              onChange={(event) => {
                preferences.setLockMinutes(Number(event.target.value));
              }}
            >
              {allowed.map((minutes) => (
                <option key={minutes} value={minutes}>
                  {t('settings.minutes', { count: minutes })}
                </option>
              ))}
            </select>
          </label>
          <p className="hint">{t(desktop ? 'desktop.lockHint' : 'settings.lockHint')}</p>
          <label className="select">
            {t('settings.clearClipboard')}
            <select
              value={preferences.clipboardSeconds}
              onChange={(event) => {
                preferences.setClipboardSeconds(Number(event.target.value));
              }}
            >
              {clipboardChoices.map((seconds) => (
                <option key={seconds} value={seconds}>
                  {seconds === 0 ? t('settings.never') : t('settings.seconds', { count: seconds })}
                </option>
              ))}
            </select>
          </label>
          <p className="hint">{t(desktop ? 'desktop.clipboardHint' : 'settings.clipboardHint')}</p>
          {desktop?.settings}
        </Card>
      </Columns>
      <Security vault={vault} onSignedOut={onSignedOut} />
      <p className="hint">
        {t('settings.license')}{' '}
        <a href={SOURCE_URL} target="_blank" rel="noopener noreferrer">
          {t('settings.source')}
        </a>
      </p>
    </main>
  );
}
