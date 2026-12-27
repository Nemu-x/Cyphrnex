import { useTranslation } from '@cyphrnex/i18n';
import { useEffect, useState } from 'react';
import { changeWindow, loadState, type State, type WindowSettings } from './bridge.ts';

const everywhere = ['closeToTray', 'lockWhenHidden'] as const;

/** What only a program can do: stay in the tray, and notice that its window is hidden. */
export function DesktopSettings({ initial, server }: { initial: State; server: string }) {
  const { t } = useTranslation();
  const [window, setWindow] = useState<WindowSettings>(initial);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    // They may have changed since the application started.
    loadState().then(setWindow, () => undefined);
  }, []);
  const choices = initial.canLockWithSystem
    ? ([...everywhere, 'lockWithSystem'] as const)
    : everywhere;
  const modifier = navigator.userAgent.includes('Mac') ? '⌘' : 'Ctrl+';

  async function change(next: WindowSettings) {
    setFailed(false);
    setWindow(next);
    try {
      await changeWindow(next);
    } catch {
      setFailed(true);
      setWindow(await loadState());
    }
  }

  return (
    <fieldset>
      <legend>{t('desktop.title')}</legend>
      {choices.map((choice) => (
        <label key={choice} className="choice">
          <input
            type="checkbox"
            checked={window[choice]}
            onChange={(event) => {
              void change({
                closeToTray: window.closeToTray,
                lockWhenHidden: window.lockWhenHidden,
                lockWithSystem: window.lockWithSystem,
                [choice]: event.target.checked,
              });
            }}
          />
          {t(`desktop.${choice}`)}
        </label>
      ))}
      <p className="hint">{t('desktop.trayHint')}</p>
      <p className="hint">
        {t('desktop.shortcuts', {
          search: `${modifier}K`,
          add: `${modifier}N`,
          lock: `${modifier}L`,
          settings: `${modifier},`,
        })}
      </p>
      <p className="hint">{t('desktop.version', { version: initial.version, server })}</p>
      <p className="error" role="alert">
        {failed && t('desktop.failed')}
      </p>
    </fieldset>
  );
}
