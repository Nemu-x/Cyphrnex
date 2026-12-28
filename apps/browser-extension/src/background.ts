/**
 * Opens the panel, from the toolbar or from the menu of an input. Both also grant access to
 * the current page, so the panel is told to look at it again. No secret ever reaches this
 * script.
 */
import type { PanelMessage } from './page.ts';

interface Sidebar {
  sidebarAction?: { open: () => Promise<void> };
}

const FILL = 'fill';

function openPanel(windowId: number, message: PanelMessage) {
  const { sidebarAction } = chrome as unknown as Sidebar;
  // Both calls must happen before anything asynchronous, or the click expires.
  const opened = sidebarAction ? sidebarAction.open() : chrome.sidePanel.open({ windowId });
  void opened
    .then(() => chrome.runtime.sendMessage(message))
    // Nobody listens yet when the panel is just starting. It then checks by itself.
    .catch(() => undefined);
}

chrome.runtime.onInstalled.addListener(() => {
  // An update finds the entry of the version before.
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: FILL,
      title: chrome.i18n.getMessage(FILL),
      contexts: ['editable'],
    });
  });
});

chrome.action.onClicked.addListener((tab) => {
  openPanel(tab.windowId, { kind: 'granted' });
});

chrome.contextMenus.onClicked.addListener(({ menuItemId, frameId }, tab) => {
  if (menuItemId !== FILL || !tab) return;
  const { id: tabId, windowId } = tab;
  // Embedded pages may belong to somebody else, and are never filled.
  const isEmbedded = Boolean(frameId);
  openPanel(
    windowId,
    tabId === undefined || isEmbedded ? { kind: 'granted' } : { kind: 'fill', tabId },
  );
});
