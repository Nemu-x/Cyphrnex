import { useCallback, useEffect, useState } from 'react';

/** Takes an invitation out of the address, so that it does not stay in the history. */
function takeLink(): string | null {
  const { hash, pathname, search } = window.location;
  if (!hash.startsWith('#join=')) return null;
  window.history.replaceState(null, '', pathname + search);
  return hash;
}

/** The invitation link that was opened. It contains a secret and is kept in memory only. */
export function useInvitationLink(): [string | null, () => void] {
  const [link, setLink] = useState<string | null>(null);
  useEffect(() => {
    function read() {
      const opened = takeLink();
      if (opened !== null) setLink(opened);
    }
    read();
    window.addEventListener('hashchange', read);
    return () => {
      window.removeEventListener('hashchange', read);
    };
  }, []);
  const clear = useCallback(() => {
    setLink(null);
  }, []);
  return [link, clear];
}
