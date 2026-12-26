import i18next, { type i18n } from 'i18next';
import { initReactI18next } from 'react-i18next';
import { en } from './en.ts';
import { ru } from './ru.ts';

export { I18nextProvider, useTranslation } from 'react-i18next';

export const languages = [
  { id: 'en', name: 'English' },
  { id: 'ru', name: 'Русский' },
] as const;

export type LanguageId = (typeof languages)[number]['id'];

declare module 'i18next' {
  interface CustomTypeOptions {
    resources: { translation: typeof en };
  }
}

export function isLanguageId(value: unknown): value is LanguageId {
  return languages.some((language) => language.id === value);
}

/** The first supported language that the browser asks for. */
export function systemLanguage(): LanguageId {
  const preferred = navigator.languages.map((tag) => tag.split('-')[0]);
  return preferred.find(isLanguageId) ?? 'en';
}

/** All locales are bundled: air-gapped installations cannot fetch them later. */
export function createI18n(language: LanguageId): i18n {
  const instance = i18next.createInstance();
  void instance.use(initReactI18next).init({
    lng: language,
    fallbackLng: 'en',
    initAsync: false,
    // React escapes rendered values already.
    interpolation: { escapeValue: false },
    resources: { en: { translation: en }, ru: { translation: ru } },
  });
  return instance;
}

export type EventKind = keyof typeof en.event;
export const eventKinds = Object.keys(en.event) as EventKind[];
/** Kinds up to this one belong to the log of the server, the others to organizations. */
const firstOfOrganizations = eventKinds.indexOf('organizationRenamed');
export const serverEventKinds = eventKinds.slice(0, firstOfOrganizations);
export const organizationEventKinds = eventKinds.slice(firstOfOrganizations);
