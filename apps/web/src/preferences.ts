import { isLanguageId, systemLanguage, type LanguageId } from '@cyphrnex/i18n';
import { defaultTheme, isThemeId, type ThemeId } from '@cyphrnex/themes';

/**
 * The only module allowed to touch persistent browser storage, and only for these
 * non-sensitive values. Vault data and keys must never be stored here.
 */
const THEME_KEY = 'cyphrnex.theme';
const LANGUAGE_KEY = 'cyphrnex.language';
const LOCK_KEY = 'cyphrnex.lockMinutes';
const CLIPBOARD_KEY = 'cyphrnex.clipboardSeconds';

export const lockChoices = [1, 5, 10, 15, 30, 60, 120, 240, 480] as const;
/** Zero keeps the clipboard. */
export const clipboardChoices = [30, 60, 120, 0] as const;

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

/** Stored values could be manipulated, so only known choices count. */
function loadChoice(key: string, choices: readonly number[], fallback: number): number {
  const stored = read(key);
  return choices.find((choice) => String(choice) === stored) ?? fallback;
}

export function loadLockMinutes(): number {
  return loadChoice(LOCK_KEY, lockChoices, 10);
}

export function saveLockMinutes(minutes: number) {
  write(LOCK_KEY, String(minutes));
}

export function loadClipboardSeconds(): number {
  return loadChoice(CLIPBOARD_KEY, clipboardChoices, 60);
}

export function saveClipboardSeconds(seconds: number) {
  write(CLIPBOARD_KEY, String(seconds));
}
