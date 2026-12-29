import type { ReactNode } from 'react';
import { FieldError, Text as AriaText } from 'react-aria-components';

export interface FieldMessagesProps {
  /** Help under the control, linked to it by `aria-describedby`. */
  description?: ReactNode;
  /** The error, linked the same way; shown only while the field is invalid. */
  error?: string;
}

/**
 * A field's help and error lines, in the slots React Aria links to the control. Both render on the
 * server: the error from the `isInvalid` the field is given, with no validation running.
 */
export function FieldMessages({ description, error }: FieldMessagesProps) {
  return (
    <>
      {description ? (
        <AriaText slot="description" className="text-muted-foreground text-sm">
          {description}
        </AriaText>
      ) : null}
      {error ? (
        <FieldError className="text-destructive text-sm">{error}</FieldError>
      ) : null}
    </>
  );
}
