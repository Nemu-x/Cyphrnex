import { useEffect, useState } from 'react';
import { accessPage, type PageAnswer, type PageRequest } from './fill.ts';
import { originOf } from './origin.ts';

export interface Page {
  tabId: number;
  origin: string;
}

/** The current page, or null while the person has not granted access to it. */
async function currentPage(): Promise<Page | null> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const origin = tab?.url ? originOf(tab.url) : null;
  return tab?.id !== undefined && origin ? { tabId: tab.id, origin } : null;
}

export function usePage(): Page | null {
  const [page, setPage] = useState<Page | null>(null);
  useEffect(() => {
    let current = 0;
    function update() {
      const request = ++current;
      void currentPage().then((next) => {
        if (request === current) setPage(next);
      });
    }
    /** Only from the own background script. The message itself carries nothing. */
    function onMessage(message: unknown, sender: chrome.runtime.MessageSender) {
      if (sender.id === chrome.runtime.id && message === 'pageGranted') update();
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
