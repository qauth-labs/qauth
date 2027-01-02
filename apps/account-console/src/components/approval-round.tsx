import { Button, Heading, Link, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { useCallback, useEffect, useId, useRef, useState } from 'react';

import type { ActionResult } from '../server/account-actions';

/**
 * THE WAIT FOR A PASSKEY APPROVAL, IN THE BROWSER (#1665). The action route
 * answers `approve` when a change needs the person's passkey for exactly that
 * change. They give it on the realm's own page, in a tab of its own or on
 * another device, so nothing tells this page when they did: it asks the route
 * again every few seconds, until the answer is another one. The server runs the
 * change, once, when it finds the approval given.
 */

/** How often the page asks: the account API takes 120 reads a minute of one person. */
const ASK_EVERY_MS = 3_000;

type Asked = Extract<ActionResult, { kind: 'approve' }>;

/** What the page posts of an action that waits for an approval. */
type ApprovalBody = {
  readonly action: 'resume' | 'cancel';
  readonly id: string;
};

/** Posts to the action route. It never rejects: no answer reads as `account_console_unreachable`. */
type Ask = (body: ApprovalBody) => Promise<ActionResult>;

/** An approval the page waits for, and the person's way out of it. */
export interface AwaitedApproval {
  readonly asked: Asked;
  readonly cancel: () => void;
}

/** For a page that is gone: whatever waits for the answer does nothing more. */
const never = <T,>() => new Promise<T>(() => undefined);

const isUnanswered = (result: ActionResult) =>
  result.kind === 'refused' && result.code === 'account_console_unreachable';

/**
 * Ask with `ask` until `asked` is answered. One post at a time: a cancel waits
 * for the post on its way, whose answer may be that the change was made.
 */
function startRound(asked: Asked, ask: Ask, everyMs: number) {
  let cancelled = false;
  let stopped = false;
  let wake = () => undefined as void;
  const pause = () =>
    new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, everyMs);
      wake = () => {
        clearTimeout(timer);
        resolve();
      };
      if (cancelled || stopped) wake();
    });

  async function answered(): Promise<ActionResult> {
    let unanswered: ActionResult | undefined;
    for (;;) {
      await pause();
      if (stopped) return never();
      const action = cancelled ? 'cancel' : 'resume';
      const last = Date.parse(asked.expiresAt) <= Date.now();
      const result = await ask({ action, id: asked.id });
      if (stopped) return never();
      if (result.kind === 'approve') {
        // Also past the end, by this device's clock: the server's decides.
        unanswered = undefined;
        continue;
      }
      if (isUnanswered(result) && action === 'resume' && !last) {
        unanswered = result;
        continue;
      }
      // Gone after a post that got no answer: that post may have made the
      // change, so the page does not say it was not made.
      return result.kind === 'closed' ? (unanswered ?? result) : result;
    }
  }

  return {
    answer: answered(),
    cancel: () => {
      cancelled = true;
      wake();
    },
    stop: () => {
      stopped = true;
      wake();
    },
  };
}

/**
 * Wait for approvals from a component, one at a time: the returned function
 * hands what to show to `show`, and resolves with the answer that ends the
 * wait. It stops asking, and never resolves, once the component is gone.
 */
export function useApprovalRound(
  everyMs = ASK_EVERY_MS
): (
  asked: Asked,
  ask: Ask,
  show: (approval: AwaitedApproval) => void
) => Promise<ActionResult> {
  const round = useRef<ReturnType<typeof startRound> | undefined>(undefined);
  const mounted = useRef(false);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      round.current?.stop();
    };
  }, []);
  return useCallback(
    (asked, ask, show) => {
      if (!mounted.current) return never();
      const started = startRound(asked, ask, everyMs);
      round.current = started;
      show({ asked, cancel: started.cancel });
      return started.answer;
    },
    [everyMs]
  );
}

/**
 * What the page shows while it waits: that nothing has changed yet, the link to
 * the approval page, and the button that calls the change off. It takes the
 * focus as it appears. The page is never opened for the person: they go to it,
 * so a page that asks for their passkey is one they opened.
 */
export function ApprovalPanel({
  approval: { asked, cancel },
  what,
}: {
  readonly approval: AwaitedApproval;
  /** What the change does, in a sentence. */
  readonly what: string;
}) {
  const { t } = useTranslator();
  const id = useId();
  const region = useRef<HTMLElement>(null);
  const [cancelling, setCancelling] = useState(false);
  useEffect(() => region.current?.focus(), []);
  return (
    <section
      ref={region}
      tabIndex={-1}
      aria-labelledby={`${id}-heading`}
      aria-describedby={`${id}-what ${id}-body`}
      data-approve-action={asked.name}
      className="rounded-surface border-border flex flex-col gap-3 border p-4"
    >
      <Heading level={2} id={`${id}-heading`}>
        {t('account.action.approve.heading')}
      </Heading>
      <p id={`${id}-what`} className="text-foreground font-medium">
        {what}
      </p>
      <Text id={`${id}-body`}>{t('account.action.approve.body')}</Text>
      <Link href={asked.url} target="_blank" className="self-start">
        {t('account.action.approve.open')}
      </Link>
      <Text>{t('account.action.approve.other-device')}</Text>
      <Text role="status" size="sm" tone="muted">
        {t('account.action.approve.waiting')}
      </Text>
      <div>
        <Button
          type="button"
          variant="outline"
          loading={cancelling}
          onClick={() => {
            setCancelling(true);
            cancel();
          }}
        >
          {t('account.action.approve.cancel')}
        </Button>
      </div>
    </section>
  );
}
