import { useEffect, useRef, useState } from 'react';

/** How long a "copied" line is said, in milliseconds. */
const COPIED_FOR_MS = 2000;

/** Whether this browser lets the page write to the clipboard: a secure context with the Clipboard API. */
export function canCopy(): boolean {
  return (
    typeof window !== 'undefined' &&
    window.isSecureContext &&
    navigator.clipboard !== undefined
  );
}

/**
 * Copying a value the page shows (#687): `copy` writes it to the clipboard,
 * and `copied` says so for two seconds. A browser that refuses leaves the
 * value on the page, to copy by hand; offer the button only where
 * {@link canCopy}, once the page runs.
 */
export function useCopy(): {
  readonly copied: boolean;
  readonly copy: (text: string) => void;
} {
  const [copied, setCopied] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);

  useEffect(() => () => clearTimeout(timer.current), []);

  const copy = (text: string) => {
    navigator.clipboard.writeText(text).then(
      () => {
        setCopied(true);
        clearTimeout(timer.current);
        timer.current = setTimeout(() => setCopied(false), COPIED_FOR_MS);
      },
      () => {
        // The value stays on the page, to copy by hand.
      }
    );
  };
  return { copied, copy };
}
