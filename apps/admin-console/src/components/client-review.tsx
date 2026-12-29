import { Text } from '@qauth-labs/ui';
import {
  type ReactNode,
  useCallback,
  useEffect,
  useRef,
  useState,
} from 'react';

import {
  ChangeReview,
  type DoneResult,
  type ProposedChange,
  type RefusedResult,
} from './administration';

/** A change a client screen asks the admin to review: its heading, what it does, and the change. */
export interface AskedReview {
  readonly heading: string;
  readonly note: string;
  readonly change: ProposedChange;
}

/**
 * A review a part of the page waits on (#701): the shared add-app wizard's create, and the shared
 * secret and session panels' changes, call the page and wait for what it answers. `ask` shows the
 * change's review, its diff and, for a security operation, the step-up; it settles with the admin
 * API's answer once the change ran, or `null` when the admin leaves the review. The review takes
 * the focus when it opens. A refusal stays in the review, which the admin leaves; `onRefused` hears
 * of it too, so a page can say its client moved on.
 */
export function useAskedReview(
  csrf: string,
  onRefused?: (result: RefusedResult) => void
): {
  readonly ask: (review: AskedReview) => Promise<DoneResult | null>;
  readonly open: boolean;
  readonly element: ReactNode;
} {
  const [asked, setAsked] = useState<{
    readonly review: AskedReview;
    readonly settle: (result: DoneResult | null) => void;
  } | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (asked !== null) ref.current?.focus();
  }, [asked]);

  const ask = useCallback(
    (review: AskedReview) =>
      new Promise<DoneResult | null>((resolve) => {
        setAsked((current) => {
          // A second ask replaces the first, which settles as left.
          current?.settle(null);
          return { review, settle: resolve };
        });
      }),
    []
  );

  const done = useCallback(
    (result: DoneResult) => {
      asked?.settle(result);
      setAsked(null);
    },
    [asked]
  );

  const element =
    asked === null ? null : (
      <div ref={ref} tabIndex={-1} className="outline-none">
        <ChangeReview
          heading={asked.review.heading}
          change={asked.review.change}
          csrf={csrf}
          onCancel={() => {
            asked.settle(null);
            setAsked(null);
          }}
          onDone={done}
          {...(onRefused === undefined ? {} : { onRefused })}
        >
          <Text>{asked.review.note}</Text>
        </ChangeReview>
      </div>
    );

  return { ask, open: asked !== null, element };
}
