/**
 * Opens the panel. The click also grants access to the current page, so the panel
 * is told to look at it again. No secret ever reaches this script.
 */
interface Sidebar {
  sidebarAction?: { open: () => Promise<void> };
}

chrome.action.onClicked.addListener((tab) => {
  const { sidebarAction } = chrome as unknown as Sidebar;
  // Both calls must happen before anything asynchronous, or the click expires.
  const opened = sidebarAction
    ? sidebarAction.open()
    : chrome.sidePanel.open({ windowId: tab.windowId });
  void opened
    .then(() => chrome.runtime.sendMessage('pageGranted'))
    // Nobody listens yet when the panel is just starting. It then checks by itself.
    .catch(() => undefined);
});
