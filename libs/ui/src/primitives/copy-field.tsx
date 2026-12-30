import {
  type RefObject,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
} from 'react';

import { useTranslator } from '../i18n/context';
import { cn } from '../lib/utils';
import { Button } from './button';

export interface CopyFieldProps {
  /** The value to display and copy. */
  value: string;
  /** The field's heading, and the name of its copy button ("Copy <label>"). */
  label: string;
  /** Render the value in the monospace font (default). */
  mono?: boolean;
  /**
   * Keep the value's line breaks and indentation: a code snippet (#712), shown as a block the
   * button sits above. Default: one line, which scrolls sideways when it is long.
   */
  multiline?: boolean;
}

/** How long the button says "Copied" after a copy, in milliseconds. */
const COPIED_FOR_MS = 2000;

/**
 * Whether the element's content is wider than its box, so that it scrolls sideways, measured
 * again when the value or the element's size changes. A region that scrolls takes the focus, so
 * that a keyboard can scroll it (WCAG 2.1.1; axe's `scrollable-region-focusable`).
 */
function useScrollsSideways<T extends HTMLElement>(
  value: string
): [RefObject<T | null>, boolean] {
  const ref = useRef<T>(null);
  const [scrolls, setScrolls] = useState(false);
  useLayoutEffect(() => {
    const element = ref.current;
    if (!element) return;
    const measure = () =>
      setScrolls(element.scrollWidth > element.clientWidth + 1);
    measure();
    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => observer.disconnect();
  }, [value]);
  return [ref, scrolls];
}

/**
 * A read-only value with a copy-to-clipboard button: a client id, a secret shown once, or with
 * `multiline` a code snippet. It holds
 * no state beyond a short "copied" flag: the caller owns the value's lifetime, so a secret is
 * gone the moment its parent unmounts.
 *
 * The value renders on the server; the copy button needs JavaScript and a secure context. Without
 * them the value stays selectable for a manual copy.
 *
 * **Role:** a `group` named by the label, holding the value (`code`) and a `button` named
 * "Copy <label>", for two seconds after a copy "Copied <label>". A copy is announced through a `status` region.
 *
 * **Keyboard:** Tab reaches the value when it is too wide for its box, so the arrow keys scroll
 * it, then the button; Enter or Space copies.
 *
 * **States:** default; focus (on the button). It has no disabled, invalid or loading state.
 */
export function CopyField({
  value,
  label,
  mono = true,
  multiline = false,
}: CopyFieldProps) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const labelId = useId();
  const copyId = useId();
  const { t } = useTranslator();
  const [block, blockScrolls] = useScrollsSideways<HTMLPreElement>(value);
  const [line, lineScrolls] = useScrollsSideways<HTMLElement>(value);

  useEffect(() => () => clearTimeout(timer.current), []);

  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      clearTimeout(timer.current);
      timer.current = setTimeout(() => setCopied(false), COPIED_FOR_MS);
    } catch {
      // The Clipboard API may be unavailable (an insecure context); the value stays selectable
      // for a manual copy.
    }
  }

  return (
    <div
      role="group"
      aria-labelledby={labelId}
      className="flex flex-col gap-1.5"
    >
      <span id={labelId} className="text-body text-sm font-medium">
        {label}
      </span>
      <div
        className={cn(
          'flex gap-2',
          multiline ? 'flex-col-reverse items-end' : 'items-stretch'
        )}
      >
        {multiline ? (
          <pre
            ref={block}
            // A keyboard must reach a region that scrolls to scroll it (WCAG 2.1.1): only while it does.
            // oxlint-disable-next-line jsx-a11y/no-noninteractive-tabindex -- a scrolling region
            tabIndex={blockScrolls ? 0 : undefined}
            className="rounded-control border-input bg-muted text-foreground w-full overflow-x-auto border px-3 py-2 text-sm"
          >
            <code
              data-testid="copy-field-value"
              className={cn('whitespace-pre', mono ? 'font-mono' : 'font-sans')}
            >
              {value}
            </code>
          </pre>
        ) : (
          <code
            ref={line}
            // A keyboard must reach a region that scrolls to scroll it (WCAG 2.1.1): only while it does.
            // oxlint-disable-next-line jsx-a11y/no-noninteractive-tabindex -- a scrolling region
            tabIndex={lineScrolls ? 0 : undefined}
            data-testid="copy-field-value"
            className={cn(
              'rounded-control border-input bg-muted text-foreground flex min-h-9 min-w-0 flex-1 items-center overflow-x-auto border px-3 py-1.5 text-sm whitespace-nowrap',
              mono ? 'font-mono' : 'font-sans'
            )}
          >
            {value}
          </code>
        )}
        <Button
          type="button"
          variant="outline"
          onClick={() => void copy()}
          id={copyId}
          // Its name is its visible text, then the label ("Copy Client ID", "Copied Client ID"):
          // the visible text leads the name in every state and language (WCAG 2.5.3).
          aria-labelledby={`${copyId} ${labelId}`}
        >
          {copied ? t('ui.copy-field.copied') : t('ui.copy-field.copy')}
        </Button>
      </div>
      <span role="status" className="sr-only">
        {copied ? t('ui.copy-field.copied-status', { label }) : ''}
      </span>
    </div>
  );
}
