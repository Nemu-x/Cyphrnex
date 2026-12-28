import { useEffect, useEffectEvent, useState } from 'react';
import { accessPage, type PageAnswer, type PageRequest } from './fill.ts';
import { originOf } from './origin.ts';

export interface Page {
  tabId: number;
  origin: string;
}

/**
 * What the background script says after a click. Panels of all windows hear it, so a request
 * to fill names the tab.
 */
export type PanelMessage = { kind: 'granted' } | { kind: 'fill'; tabId: number };

/** The current page, or null while the person has not granted access to it. */
async function currentPage(): Promise<Page | null> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const origin = tab?.url ? originOf(tab.url) : null;
  return tab?.id !== undefined && origin ? { tabId: tab.id, origin } : null;
}

/** Calls `onFill` whenever the person asks to fill the page from the menu of an input. */
export function usePage(onFill: (page: Page) => void): Page | null {
  const [page, setPage] = useState<Page | null>(null);
  const fill = useEffectEvent(onFill);
  useEffect(() => {
    let current = 0;
    function look(tabId: number | null) {
      const request = ++current;
      void currentPage().then((next) => {
        if (request !== current) return;
        setPage(next);
        if (next && next.tabId === tabId) fill(next);
      });
    }
    function update() {
      look(null);
    }
    /** Only from the own background script. */
    function onMessage(message: unknown, sender: chrome.runtime.MessageSender) {
      if (sender.id !== chrome.runtime.id) return;
      const known = message as PanelMessage;
      look(known.kind === 'fill' ? known.tabId : null);
    }
    update();
    chrome.tabs.onActivated.addListener(update);
    chrome.tabs.onUpdated.addListener(update);
    chrome.runtime.onMessage.addListener(onMessage);
    return () => {
      current = -1;
      chrome.tabs.onActivated.removeListener(update);
      chrome.tabs.onUpdated.removeListener(update);
      chrome.runtime.onMessage.removeListener(onMessage);
    };
  }, []);
  return page;
}

/**
 * Uses the top frame only. Embedded frames may belong to someone else. Returns null if the
 * page is another one by now.
 */
export async function access(page: Page, request: PageRequest): Promise<PageAnswer | null> {
  const [result] = await chrome.scripting.executeScript({
    target: { tabId: page.tabId, frameIds: [0] },
    func: accessPage,
    args: [page.origin, request],
  });
  return result?.result ?? null;
}
