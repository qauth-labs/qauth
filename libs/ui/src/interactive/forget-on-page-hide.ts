import { useEffect, useEffectEvent } from 'react';
import { flushSync } from 'react-dom';

/**
 * Calls `forget` when the page is left while `active`, for a value the page shows once: a browser
 * may keep the page as it is for its Back button (the back/forward cache), so the value must be off
 * the page, and out of its state, before that. `forget` sets state; it is applied at once, since
 * nothing of the page runs after the event.
 */
export function useForgetOnPageHide(active: boolean, forget: () => void): void {
  const onHide = useEffectEvent(() => flushSync(forget));
  useEffect(() => {
    if (!active) return;
    const listener = () => onHide();
    window.addEventListener('pagehide', listener);
    return () => window.removeEventListener('pagehide', listener);
  }, [active]);
}
