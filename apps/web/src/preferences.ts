import { isLanguageId, systemLanguage, type LanguageId } from '@cyphrnex/i18n';
import { defaultTheme, isThemeId, type ThemeId } from '@cyphrnex/themes';

/**
 * The only module allowed to touch persistent browser storage, and only for these
 * two non-sensitive values. Vault data and keys must never be stored here.
 */
const THEME_KEY = 'cyphrnex.theme';
const LANGUAGE_KEY = 'cyphrnex.language';

function read(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null; // Storage may be blocked; preferences then last for the session.
  }
}

function write(key: string, value: string) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // See read().
  }
}

export function loadTheme(): ThemeId {
  const stored = read(THEME_KEY);
  return isThemeId(stored) ? stored : defaultTheme;
}

export function saveTheme(theme: ThemeId) {
  write(THEME_KEY, theme);
}

export function loadLanguage(): LanguageId {
  const stored = read(LANGUAGE_KEY);
  return isLanguageId(stored) ? stored : systemLanguage();
}

export function saveLanguage(language: LanguageId) {
  write(LANGUAGE_KEY, language);
}
