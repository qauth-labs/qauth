import { Button, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { type FormEvent, useEffect, useId, useRef, useState } from 'react';
import { flushSync } from 'react-dom';

import {
  RECOVERY_CODES_FILE_NAME,
  type RecoveryCodeSet,
  recoveryCodesText,
} from './recovery-codes-data';
import { useHydrated } from './sign-in-methods';

/** How long "Codes copied" is said, in milliseconds. */
const COPIED_FOR_MS = 2000;

/** Whether this browser lets the page write to the clipboard: a secure context with the Clipboard API. */
function canCopy(): boolean {
  return (
    typeof window !== 'undefined' && window.isSecureContext && navigator.clipboard !== undefined
  );
}

/**
 * A new set of recovery codes, shown once (#687, ACC-07), as the realm's own
 * recovery-codes page shows one (#650, CER-07): the ten codes in a list, with
 * "Copy the codes" (where the browser allows the page the clipboard), "Download
 * the codes" (a text file the page makes itself, one code a line) and "Print
 * the codes" (the list alone, in black on white: `styles/app.css`).
 *
 * The page holds the codes in its memory alone: they are in no address, no
 * HTML the server renders and no cache. "Done" asks the person to confirm
 * they saved them, then `onDone` forgets them; leaving the page forgets them
 * too (`pagehide`), so the browser's back-forward cache keeps no copy.
 *
 * Its heading takes the focus when it appears: the person's next step is here.
 */
export function RecoveryCodeSheet({
  set,
  onDone,
}: {
  readonly set: RecoveryCodeSet;
  /** The person saved them, or leaves the page: forget them. */
  readonly onDone: () => void;
}) {
  const { t } = useTranslator();
  const hydrated = useHydrated();
  const headingId = useId();
  const headingRef = useRef<HTMLHeadingElement>(null);
  const checkboxRef = useRef<HTMLInputElement>(null);
  const [copied, setCopied] = useState(false);
  const [unconfirmed, setUnconfirmed] = useState(false);
  const copiedTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const forget = useRef(onDone);
  forget.current = onDone;

  useEffect(() => {
    headingRef.current?.focus();
  }, []);

  useEffect(() => {
    // Gone from the page before it is frozen in the back-forward cache.
    const onPageHide = () => flushSync(() => forget.current());
    window.addEventListener('pagehide', onPageHide);
    return () => {
      window.removeEventListener('pagehide', onPageHide);
      clearTimeout(copiedTimer.current);
    };
  }, []);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(recoveryCodesText(set));
      setCopied(true);
      clearTimeout(copiedTimer.current);
      copiedTimer.current = setTimeout(() => setCopied(false), COPIED_FOR_MS);
    } catch {
      // The codes stay on the page, to download, print or copy by hand.
    }
  };

  const download = () => {
    const url = URL.createObjectURL(new Blob([recoveryCodesText(set)], { type: 'text/plain' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = RECOVERY_CODES_FILE_NAME;
    link.hidden = true;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 0);
  };

  const onSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (checkboxRef.current?.checked !== true) {
      setUnconfirmed(true);
      checkboxRef.current?.focus();
      return;
    }
    onDone();
  };

  return (
    <section
      aria-labelledby={headingId}
      className="border-border rounded-surface flex flex-col gap-4 border p-4"
      data-recovery-code-sheet=""
    >
      <div className="flex flex-col gap-2">
        <Heading level={2} id={headingId} ref={headingRef} tabIndex={-1} className="outline-none">
          {t('account.recovery-codes.sheet.heading')}
        </Heading>
        <Text tone="muted">{t('account.recovery-codes.sheet.lead')}</Text>
        <Text>{t('account.recovery-codes.sheet.once')}</Text>
      </div>
      <div data-print-area="">
        <p className="hidden font-medium print:block">
          {t('account.recovery-codes.sheet.list-label')}
        </p>
        <ol
          aria-label={t('account.recovery-codes.sheet.list-label')}
          className="rounded-control border-border bg-muted grid grid-cols-[repeat(auto-fill,minmax(19ch,1fr))] gap-x-4 gap-y-1 border p-4 font-mono text-base whitespace-nowrap print:border-0 print:bg-transparent"
          data-codes=""
        >
          {set.codes.map((code) => (
            <li key={code}>{code}</li>
          ))}
        </ol>
      </div>
      <div className="flex flex-wrap gap-2">
        {hydrated && canCopy() ? (
          <Button type="button" variant="outline" onClick={() => void copy()}>
            {copied
              ? t('account.recovery-codes.sheet.copied')
              : t('account.recovery-codes.sheet.copy')}
          </Button>
        ) : null}
        <Button type="button" variant="outline" disabled={!hydrated} onClick={download}>
          {t('account.recovery-codes.sheet.download')}
        </Button>
        <Button type="button" variant="outline" disabled={!hydrated} onClick={() => window.print()}>
          {t('account.recovery-codes.sheet.print')}
        </Button>
      </div>
      <span role="status" className="sr-only">
        {copied ? t('account.recovery-codes.sheet.copied') : ''}
      </span>
      <form onSubmit={onSubmit} noValidate className="flex flex-col gap-3">
        <div className="flex flex-col gap-1">
          <label
            htmlFor="recovery-codes-saved"
            className="text-body flex w-fit cursor-pointer items-start gap-2 text-sm"
          >
            <input
              ref={checkboxRef}
              id="recovery-codes-saved"
              type="checkbox"
              required
              onChange={() => setUnconfirmed(false)}
              className="accent-primary mt-0.5 size-4 shrink-0 cursor-pointer"
              {...(unconfirmed
                ? { 'aria-invalid': true, 'aria-describedby': 'recovery-codes-saved-error' }
                : {})}
            />
            <span>{t('account.recovery-codes.sheet.confirm')}</span>
          </label>
          {unconfirmed ? (
            <Text id="recovery-codes-saved-error" size="sm" className="text-destructive">
              {t('account.recovery-codes.sheet.confirm-needed')}
            </Text>
          ) : null}
        </div>
        <div>
          <Button type="submit">{t('account.recovery-codes.sheet.done')}</Button>
        </div>
      </form>
    </section>
  );
}
