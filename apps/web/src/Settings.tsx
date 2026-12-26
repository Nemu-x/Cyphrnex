import { isLanguageId, languages, useTranslation } from '@cyphrnex/i18n';
import { themes, type ThemeId } from '@cyphrnex/themes';
import { saveLanguage } from './preferences.ts';

const SOURCE_URL = 'https://github.com/Nemu-x/Cyphrnex';

interface Props {
  email: string;
  theme: ThemeId;
  onThemeChange: (theme: ThemeId) => void;
}

export function Settings({ email, theme, onThemeChange }: Props) {
  const { t, i18n } = useTranslation();
  return (
    <main className="settings">
      <h1>{t('settings.title')}</h1>
      <p>{t('settings.signedInAs', { email })}</p>
      <p className="hint">{t('settings.autoLock')}</p>
      <fieldset>
        <legend>{t('settings.theme')}</legend>
        {themes.map(({ id, name }) => (
          <label key={id} className="choice">
            <input
              type="radio"
              name="theme"
              checked={theme === id}
              onChange={() => {
                onThemeChange(id);
              }}
            />
            {name}
          </label>
        ))}
      </fieldset>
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
      <p className="hint">
        {t('settings.license')}{' '}
        <a href={SOURCE_URL} target="_blank" rel="noopener noreferrer">
          {t('settings.source')}
        </a>
      </p>
    </main>
  );
}
