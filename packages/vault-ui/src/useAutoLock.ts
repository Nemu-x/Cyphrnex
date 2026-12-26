import { useEffect } from 'react';

const IDLE_LIMIT_MS = 10 * 60 * 1000;
const events = ['pointerdown', 'keydown', 'wheel', 'touchmove'] as const;

/** Calls `lock` after ten minutes without input, also if the device slept meanwhile. */
export function useAutoLock(lock: () => void) {
  useEffect(() => {
    let lastInput = Date.now();
    // Timers stop while a device sleeps, so the clock decides.
    function check() {
      if (Date.now() - lastInput < IDLE_LIMIT_MS) return;
      stop();
      lock();
    }
    function onInput() {
      // Input after waking up must not extend an expired session.
      check();
      lastInput = Date.now();
    }
    const timer = setInterval(check, 5000);
    document.addEventListener('visibilitychange', check);
    for (const event of events) window.addEventListener(event, onInput, { passive: true });
    function stop() {
      clearInterval(timer);
      document.removeEventListener('visibilitychange', check);
      for (const event of events) window.removeEventListener(event, onInput);
    }
    return stop;
  }, [lock]);
}
