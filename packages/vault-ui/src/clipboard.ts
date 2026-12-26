/**
 * Clears the clipboard some time after something was copied from the vault.
 *
 * Best effort: browsers let a page write only while it has the focus, so clearing can
 * be delayed until someone returns to it. Reading would need a permission, therefore
 * something copied elsewhere in the meantime is cleared as well. Clipboard history and
 * synchronisation of the operating system keep their own copies.
 */
let seconds = 60;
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

export async function copyToClipboard(value: string) {
  await navigator.clipboard.writeText(value);
  clearTimeout(timer);
  dueAt = seconds > 0 ? Date.now() + seconds * 1000 : null;
  if (dueAt === null) return;
  timer = setTimeout(clear, seconds * 1000);
  // Adding the same listener again has no effect.
  window.addEventListener('focus', clear);
}
