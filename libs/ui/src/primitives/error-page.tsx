import { useId } from 'react';

import { useTranslator } from '../i18n/context';
import { Heading } from './heading';
import { Text } from './text';

export interface ErrorPageProps {
  /** What happened, in a few words: the page's heading. "This link has expired." */
  title: string;
  /** What happened, in a sentence. */
  description: string;
  /** What to do now. "Go back to the app and sign in again." */
  action: string;
  /** The trace id of the request, which support can look up. */
  traceId: string;
  /**
   * A detail for the reader, such as an error code. It is shown as text, never parsed as HTML.
   * Never pass anything an attacker could use: no stack, no query, no internal name (ADR-020 §3).
   */
  detail?: string;
  /**
   * The label in front of the trace id. Default `ui.error-page.trace-id-label` of the catalog
   * ("Trace ID") in the page's locale.
   */
  traceIdLabel?: string;
}

/**
 * The one design of an error, info or expired page (ADR-020 §3): what happened, what to do, and
 * the request's trace id. It renders text only: every prop is a string, and each is written into
 * the page as text, so a value that holds markup shows as that markup's characters. Put it in a
 * {@link PageShell}; the app adds a link back where it has one.
 *
 * **Role:** a `section` named by its `h1` heading.
 *
 * **Keyboard:** none of its own; the trace id can be selected.
 *
 * **States:** default only.
 */
export function ErrorPage({
  title,
  description,
  action,
  traceId,
  detail,
  traceIdLabel,
}: ErrorPageProps) {
  const headingId = useId();
  const { t, rich } = useTranslator();
  // String() keeps the promise of text only for a caller that passes something else past the types.
  return (
    <section aria-labelledby={headingId} className="flex flex-col gap-4">
      <Heading level={1} id={headingId}>
        {String(title)}
      </Heading>
      <Text>{String(description)}</Text>
      <Text>{String(action)}</Text>
      {detail === undefined ? null : (
        <Text tone="muted" className="font-mono text-sm break-words">
          {String(detail)}
        </Text>
      )}
      <Text tone="muted" size="sm">
        {rich('ui.error-page.trace-id', {
          label: String(traceIdLabel ?? t('ui.error-page.trace-id-label')),
          traceId: String(traceId),
          // `data-trace-id` marks a value that is new on every request: the visual check
          // (apps/ui-checks) masks it.
          code: (chunks) => (
            <code data-trace-id="" className="text-foreground select-all">
              {chunks}
            </code>
          ),
        })}
      </Text>
    </section>
  );
}
