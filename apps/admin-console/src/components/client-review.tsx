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

/** What a review settles with when the admin leaves it. */
export interface LeftReview {
  readonly kind: 'left';
  /** A save of it got no answer, so the change may have run; `false` when nothing of it ran. */
  readonly mayHaveRun: boolean;
}

/**
 * A review a part of the page waits on (#701): the shared add-app wizard's create, and the shared
 * secret and session panels' changes, call the page and wait for what it answers. `ask` shows the
 * change's review, its diff and, for a security operation, the step-up; it settles with the admin
 * API's answer once the change ran, or with a {@link LeftReview} when the admin leaves the review,
 * which says whether a save of it may have run all the same. The review takes the focus when it
 * opens. A refusal stays in the review, which the admin leaves; `onRefused` hears
 * of it too, so a page can say its client moved on.
 */
export function useAskedReview(
  csrf: string,
  onRefused?: (result: RefusedResult) => void
): {
  readonly ask: (review: AskedReview) => Promise<DoneResult | LeftReview>;
  readonly open: boolean;
  readonly element: ReactNode;
} {
  const [asked, setAsked] = useState<{
    readonly review: AskedReview;
    readonly settle: (result: DoneResult | LeftReview) => void;
  } | null>(null);
  // Whether a save of the open review may have run: true from then on, whatever a later save answers.
  const unanswered = useRef(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (asked !== null) ref.current?.focus();
  }, [asked]);

  const ask = useCallback((review: AskedReview) => {
    const left = { kind: 'left', mayHaveRun: unanswered.current } as const;
    unanswered.current = false;
    return new Promise<DoneResult | LeftReview>((resolve) => {
      setAsked((current) => {
        // A second ask replaces the first, which settles as left.
        current?.settle(left);
        return { review, settle: resolve };
      });
    });
  }, []);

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
            asked.settle({ kind: 'left', mayHaveRun: unanswered.current });
            setAsked(null);
          }}
          onDone={done}
          onUnanswered={() => {
            unanswered.current = true;
          }}
          {...(onRefused === undefined ? {} : { onRefused })}
        >
          <Text>{asked.review.note}</Text>
        </ChangeReview>
      </div>
    );

  return { ask, open: asked !== null, element };
}
