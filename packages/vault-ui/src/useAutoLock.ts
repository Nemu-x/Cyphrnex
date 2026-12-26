import { useEffect } from 'react';

const events = ['pointerdown', 'keydown', 'wheel', 'touchmove'] as const;

/** Calls `lock` after a time without input, also if the device slept meanwhile. */
export function useAutoLock(lock: () => void, minutes: number) {
  useEffect(() => {
    let lastInput = Date.now();
    // Timers stop while a device sleeps, so the clock decides.
    function check() {
      if (Date.now() - lastInput < minutes * 60_000) return;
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
  }, [lock, minutes]);
}
