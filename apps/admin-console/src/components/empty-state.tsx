import { CopyField, Heading, Link, Text } from '@qauth-labs/ui';
import { useId } from 'react';

/** The code an empty state offers to copy: what it does, and the code. */
export interface EmptyStateSnippet {
  /** Its heading, which also names its copy button ("Copy <label>"). */
  readonly label: string;
  readonly code: string;
}

/**
 * An empty state of the admin console (ADR-020 §5, criterion 4): a section
 * with nothing to show yet says what to do next, and gives the code to do it
 * with, ready to copy. The SDK snippets of the client and provider lists are
 * `SdkEmptyState`'s; this one takes any snippet, such as a command.
 *
 * **Role:** a `region` named by its heading. The snippet is a `CopyField`:
 * Tab reaches its copy button, and its code stays selectable without
 * JavaScript.
 */
export function EmptyState({
  heading,
  body,
  snippet,
  guide,
}: {
  readonly heading: string;
  /** The next step. */
  readonly body: string;
  readonly snippet: EmptyStateSnippet;
  /** A page that explains more, such as the documentation's. */
  readonly guide?: { readonly href: string; readonly label: string };
}) {
  const headingId = useId();
  return (
    <section aria-labelledby={headingId} className="flex flex-col gap-3">
      <Heading level={2} id={headingId}>
        {heading}
      </Heading>
      <Text>{body}</Text>
      <CopyField label={snippet.label} value={snippet.code} multiline />
      {guide === undefined ? null : (
        <Link href={guide.href}>{guide.label}</Link>
      )}
    </section>
  );
}
