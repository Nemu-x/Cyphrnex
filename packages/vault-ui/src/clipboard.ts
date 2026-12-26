/**
 * Clears the clipboard some time after something was copied from the vault.
 *
 * Best effort: browsers let a page write only while it has the focus, so clearing can
 * be delayed until someone returns to it. Reading would need a permission, therefore
 * something copied elsewhere in the meantime is cleared as well. Clipboard history and
 * synchronisation of the operating system keep their own copies.
 */
let seconds = 60;
/** Copies and clears without the limits of a browser, see {@link setClipboard}. */
let system: ((value: string, seconds: number) => Promise<void>) | null = null;
let dueAt: number | null = null;
let timer: ReturnType<typeof setTimeout> | undefined;

function clear() {
  if (dueAt === null || Date.now() < dueAt || !document.hasFocus()) return;
  dueAt = null;
  navigator.clipboard.writeText('').catch(() => undefined);
}

/** Sets the delay. Zero keeps the clipboard. */
export function setClipboardTimeout(next: number) {
  seconds = next;
}

/** Uses the clipboard of the system directly, where a client can do that. */
export function setClipboard(copy: typeof system) {
  system = copy;
}

export async function copyToClipboard(value: string) {
  if (system) {
    await system(value, seconds);
    return;
  }
  await navigator.clipboard.writeText(value);
  clearTimeout(timer);
  dueAt = seconds > 0 ? Date.now() + seconds * 1000 : null;
  if (dueAt === null) return;
  timer = setTimeout(clear, seconds * 1000);
  // Adding the same listener again has no effect.
  window.addEventListener('focus', clear);
}
