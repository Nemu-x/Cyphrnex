import { createContext, useContext, type ReactNode } from 'react';
import { download } from './csv.ts';

/** What the interface needs from its surroundings: a browser, or the desktop application. */
export interface Platform {
  /** Where people reach the server with a browser. For links and addresses. */
  server: string;
  /** Returns false if the person decided against it. */
  save: (name: string, type: string, content: string | Blob) => Promise<boolean>;
  desktop?: Desktop;
}

export type DesktopSignal = 'lock' | 'quit';

export interface Desktop {
  /** Shown in the settings. */
  settings: ReactNode;
  openWebVault: () => void;
  changeServer: () => void;
  /** Names for the menu of the system, whenever the language changes. */
  describe: (labels: { open: string; lock: string; quit: string }) => void;
  /** Reports what happens outside of the window. Returns a function that ends this. */
  watch: (listener: (signal: DesktopSignal) => void) => () => void;
  quit: () => void;
}

export const browser: Platform = {
  server: location.origin,
  save(name, type, content) {
    download(name, type, content);
    return Promise.resolve(true);
  },
};

export const PlatformContext = createContext(browser);
export const usePlatform = () => useContext(PlatformContext);
