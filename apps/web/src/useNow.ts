import { useEffect, useState } from 'react';

/** Current time in milliseconds, updated on every full second so codes change on time. */
export function useNow(): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    let timer: ReturnType<typeof setTimeout>;
    function schedule() {
      timer = setTimeout(
        () => {
          setNow(Date.now());
          schedule();
        },
        1000 - (Date.now() % 1000),
      );
    }
    schedule();
    return () => {
      clearTimeout(timer);
    };
  }, []);
  return now;
}
