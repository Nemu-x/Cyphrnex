export const themes = [
  { id: 'graphite', name: 'Graphite Sakura' },
  { id: 'oled', name: 'Pure OLED' },
  { id: 'snow', name: 'Snow Sakura' },
  { id: 'midnight', name: 'Midnight' },
] as const;

export type ThemeId = (typeof themes)[number]['id'];

export const defaultTheme: ThemeId = 'graphite';

export function isThemeId(value: unknown): value is ThemeId {
  return themes.some((theme) => theme.id === value);
}
