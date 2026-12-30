import type { ReactNode } from 'react';

import { cn } from '../lib/utils';
import { SecretValue } from './secret-value';

/** One pair of a key-value list. */
export interface KeyValueItem {
  /** A stable key, unique in the list. */
  readonly key: string;
  /** The name of the value, such as "Client ID". */
  readonly label: string;
  /**
   * The value. For a secret, only whether it is set is shown (`SecretValue`), whatever is passed:
   * a secret's value never reaches the page through the list.
   */
  readonly value: ReactNode;
  /** The value is a secret. */
  readonly secret?: boolean;
  /** Show the value in the monospace font, as an identifier. */
  readonly mono?: boolean;
}

export interface KeyValueListProps {
  items: readonly KeyValueItem[];
  /** Names the list for screen readers when the heading above it does not. */
  'aria-label'?: string;
  'aria-labelledby'?: string;
  className?: string;
}

/**
 * The read-only facts of a thing, as name and value pairs: a client's id and type, a realm's
 * issuer, a key's algorithm (#678). Each name sits beside its value on a wide screen and above it
 * on a phone. A secret shows "Set" or "Not set", never its value.
 *
 * **Role:** a description list (`dl`): each name a term (`dt`), each value its definition (`dd`).
 *
 * **Keyboard:** none of its own; a link or a button in a value is reached by Tab.
 *
 * **States:** default; with a secret, set or not set. It has no focus, disabled, invalid or
 * loading state.
 */
export function KeyValueList({
  items,
  className,
  ...names
}: KeyValueListProps) {
  return (
    <dl
      {...names}
      className={cn(
        'divide-border border-border grid grid-cols-1 divide-y border-y text-sm',
        className
      )}
    >
      {items.map((item) => (
        <div
          key={item.key}
          className="grid grid-cols-1 gap-1 py-2 sm:grid-cols-[minmax(8rem,1fr)_2fr] sm:gap-4"
        >
          <dt className="text-muted-foreground font-medium">{item.label}</dt>
          <dd
            className={cn(
              'text-foreground min-w-0 wrap-anywhere',
              item.mono && 'font-mono'
            )}
          >
            {item.secret ? <SecretValue value={item.value} /> : item.value}
          </dd>
        </div>
      ))}
    </dl>
  );
}
