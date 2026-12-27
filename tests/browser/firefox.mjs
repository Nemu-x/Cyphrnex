import { firefox } from 'playwright-core';

/**
 * `fill` changes the value in the world of the page here, where React takes it for its own
 * change and forgets it. Keys work like those of a person.
 */
async function typeInsteadOfFilling(browser) {
  const page = await browser.newPage();
  const { prototype } = page.locator('input').constructor;
  prototype.fill = async function (text) {
    await this.focus();
    await this.press('Control+A');
    if (text === '') await this.press('Delete');
    else await this.pressSequentially(text);
  };
  await page.close();
}

/**
 * Starts the installed Firefox, hidden and with an empty profile of its own. Returns nothing
 * if there is none.
 */
export async function launchFirefox(preferences = {}) {
  const browser = await firefox
    .launch({
      channel: 'moz-firefox',
      // For `inWindow`. Pages get no more access through it.
      env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' },
      firefoxUserPrefs: preferences,
    })
    .catch((error) => {
      if (/is not found|isn't installed|Executable doesn't exist/i.test(String(error))) return null;
      throw error;
    });
  if (!browser) return null;
  await typeInsteadOfFilling(browser);
  // Playwright has no interface for the commands below, but Firefox accepts one connection
  // only. A new version of Playwright may need another way to it.
  const session = browser._connection.toImpl(browser)._browserSession;
  const tree = await session.send('browsingContext.getTree', { 'moz:scope': 'chrome' });
  const [{ context }] = tree.contexts;
  return {
    browser,
    /** Until Firefox ends, like in about:debugging. */
    install: (path) =>
      session.send('webExtension.install', { extensionData: { type: 'path', path } }),
    /** Runs a function in Firefox itself, outside of all pages. Takes and returns JSON. */
    async inWindow(action, ...args) {
      const answer = await session.send('script.callFunction', {
        functionDeclaration: `async (args) => JSON.stringify(await (${action})(...JSON.parse(args)))`,
        awaitPromise: true,
        target: { context },
        arguments: [{ type: 'string', value: JSON.stringify(args) }],
      });
      if (answer.type !== 'success') throw new Error(answer.exceptionDetails.text);
      return answer.result.value === undefined ? undefined : JSON.parse(answer.result.value);
    },
  };
}
