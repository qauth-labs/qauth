import { Alert, Button, Heading } from '@qauth-labs/ui';
import { I18nProvider } from '@qauth-labs/ui/i18n';
import { ConfirmDialog } from '@qauth-labs/ui/interactive';
import { type ReactNode, useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { type Locator, page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { StepUpResult } from '../server/step-up';
import {
  ChangeOutcome,
  ChangeReview,
  describedChange,
  OutOfDateNotice,
} from './administration';
import { useAskedReview } from './client-review';

/**
 * Where the focus goes as a review opens and closes (#1846), on small pages made of the ways the console's
 * own pages open one: by a button they disable, after a preview, from a dialog, and from a form they draw
 * again. The console's pages themselves are held to it by their walks (`testing/review-focus.ts`).
 */

const CHANGE = describedChange(
  'roles.update',
  { path: { realmId: 'r-1', roleId: 'role-1' } },
  { 'roles.update': true },
  [
    {
      path: 'name',
      label: 'Name',
      before: 'support',
      after: 'help-desk',
      direction: 'neutral',
    },
  ]
);

const button = (name: string) =>
  page.getByRole('button', { name, exact: true });
const press = (name: string) => userEvent.click(button(name));
const heading = (name: string) =>
  page.getByRole('heading', { name, exact: true });
const back = () => press('Back to editing');

const focused = () => document.activeElement;
/** The focus is on `target` and stays there: nothing gives it to another a moment later. */
async function expectFocus(target: Locator): Promise<void> {
  await expect.element(target).toHaveFocus();
  await new Promise((resolve) => setTimeout(resolve, 100));
  await expect.element(target).toHaveFocus();
}
const expectReviewFocus = () =>
  expect
    .poll(() => focused()?.matches('div:has(> [data-change="roles.update"])'))
    .toBe(true);

const show = (content: ReactNode) =>
  render(
    <I18nProvider locale="en">
      <main>{content}</main>
    </I18nProvider>
  );

/** Saves the change, and answers that it ran or did not. */
async function save(answer: StepUpResult): Promise<void> {
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => Response.json(answer))
  );
  await press('Save changes');
  await press('Continue to approval');
}
const REFUSED = {
  kind: 'refused',
  status: 412,
  code: 'precondition_failed',
} as const;

type Opening = 'now' | 'preview' | 'dialog';

/** A page whose section holds the button, which waits while the review is open, as most pages do. */
function RolePage({
  opening = 'now',
  keepsButton = true,
  locksOnRefusal = true,
}: {
  readonly opening?: Opening;
  /** Whether the button is on the page again once the review is closed. */
  readonly keepsButton?: boolean;
  /** Whether an out-of-date page also turns the button off. */
  readonly locksOnRefusal?: boolean;
}) {
  const [state, setState] = useState<
    'idle' | 'asking' | 'previewing' | 'reviewing' | 'reviewed' | 'saved'
  >('idle');
  const [moved, setMoved] = useState(false);
  const open = async () => {
    if (opening === 'dialog') return setState('asking');
    if (opening === 'preview') {
      setState('previewing');
      await new Promise((resolve) => setTimeout(resolve, 150));
    }
    setState('reviewing');
  };
  const waits = state === 'previewing' || state === 'reviewing';
  return (
    <section aria-labelledby="page">
      <Heading level={1} id="page">
        The role
      </Heading>
      {state === 'saved' ? <ChangeOutcome>Saved.</ChangeOutcome> : null}
      {moved ? <OutOfDateNotice>The role changed.</OutOfDateNotice> : null}
      {state === 'reviewing' ? (
        <ChangeReview
          heading="Review the change"
          change={CHANGE}
          csrf="csrf-1"
          onCancel={() => setState('reviewed')}
          onDone={() => setState('saved')}
          onRefused={() => {
            setMoved(true);
            setState('reviewed');
          }}
        />
      ) : null}
      <section aria-labelledby="part">
        <Heading level={2} id="part">
          Settings
        </Heading>
        {keepsButton || state === 'idle' ? (
          <Button
            type="button"
            disabled={waits || (moved && locksOnRefusal)}
            onClick={() => void open()}
          >
            Review
          </Button>
        ) : null}
      </section>
      <Button type="button">Another</Button>
      {state === 'asking' ? (
        <ConfirmDialog
          title="Sure?"
          phrase="yes"
          confirmLabel="Go on"
          onConfirm={() => setState('reviewing')}
          onCancel={() => setState('idle')}
        >
          Nothing yet.
        </ConfirmDialog>
      ) : null}
    </section>
  );
}

/** A page that shows its form or its review, never both: Back draws the form anew. */
function NewRolePage({ copies = 1 }: { readonly copies?: number }) {
  const [reviewing, setReviewing] = useState(false);
  return (
    <section aria-labelledby="page">
      <Heading level={1} id="page">
        Roles
      </Heading>
      {reviewing ? (
        <ChangeReview
          heading="Review the new role"
          change={CHANGE}
          csrf="csrf-1"
          onCancel={() => setReviewing(false)}
          onDone={() => undefined}
        />
      ) : (
        Array.from({ length: copies }, (_, at) => (
          <form
            key={at}
            aria-label={`New role ${at + 1}`}
            onSubmit={(event) => {
              event.preventDefault();
              setReviewing(true);
            }}
          >
            <input aria-label={`Name ${at + 1}`} />
            <Button type="submit">Review</Button>
          </form>
        ))
      )}
    </section>
  );
}

/** A page of a client, a provider, a webhook or a mapper: a refusal stays in the review. */
function AskingPage() {
  const [moved, setMoved] = useState(false);
  const [answered, setAnswered] = useState('nothing');
  const review = useAskedReview('csrf-1', () => setMoved(true));
  const ask = async () => {
    const result = await review.ask({
      heading: 'Review the client',
      note: 'What it does.',
      change: CHANGE,
    });
    setAnswered(result === null ? 'left' : 'done');
  };
  return (
    <section aria-labelledby="page">
      <Heading level={1} id="page">
        The client
      </Heading>
      <Alert variant="info">{answered}</Alert>
      {moved ? <OutOfDateNotice>The client changed.</OutOfDateNotice> : null}
      {review.element}
      <Button
        type="button"
        disabled={review.open || moved}
        onClick={() => void ask()}
      >
        Suspend
      </Button>
    </section>
  );
}

describe('a review that opens', () => {
  it.each(['now', 'preview'] as const)(
    'takes the focus (%s)',
    async (opening) => {
      await show(<RolePage opening={opening} />);
      await press('Review');
      await expectReviewFocus();
    }
  );

  it('takes the focus from the dialog that opened it, and keeps it', async () => {
    await show(<RolePage opening="dialog" />);
    await press('Review');
    await userEvent.fill(page.getByRole('textbox'), 'yes');
    await press('Go on');
    await expectReviewFocus();
    await new Promise((resolve) => setTimeout(resolve, 100));
    await expectReviewFocus();
  });
});

describe('a review left with nothing saved', () => {
  it.each(['now', 'preview'] as const)(
    'gives the focus to the button that opened it, enabled again (%s)',
    async (opening) => {
      await show(<RolePage opening={opening} />);
      await press('Review');
      await back();
      await expectFocus(button('Review'));
    }
  );

  it('gives it to the button that opened the dialog, not to the dialog that is gone', async () => {
    await show(<RolePage opening="dialog" />);
    await press('Review');
    await userEvent.fill(page.getByRole('textbox'), 'yes');
    await press('Go on');
    await back();
    await expectFocus(button('Review'));
  });

  it('gives it back when the button was pressed with the keyboard', async () => {
    await show(<NewRolePage />);
    await userEvent.click(page.getByRole('textbox'));
    await userEvent.keyboard('{Enter}');
    await expectReviewFocus();
    await userEvent.tab();
    await expect.element(button('Back to editing')).toHaveFocus();
    await userEvent.keyboard('{Enter}');
    await expectFocus(button('Review'));
  });

  it('gives it to the same button of a form the page drew again', async () => {
    await show(<NewRolePage />);
    await press('Review');
    await expect.element(button('Review')).not.toBeInTheDocument();
    await back();
    await expectFocus(button('Review'));
  });

  it('gives it to the heading when two buttons could be the one it was', async () => {
    await show(<NewRolePage copies={2} />);
    await userEvent.click(button('Review').first());
    await back();
    await expectFocus(heading('Roles'));
  });

  it("gives it to the section's heading when the button is gone, never to the page's body", async () => {
    await show(<RolePage keepsButton={false} />);
    await press('Review');
    await back();
    await expectFocus(heading('Settings'));
    expect(focused()).not.toBe(document.body);
  });

  it('gives it back after a save that did not run', async () => {
    await show(<AskingPage />);
    await press('Suspend');
    await save({ kind: 'closed', reason: 'denied' });
    await userEvent.click(page.getByRole('dialog').getByRole('button').first());
    await expectFocus(button('Save changes'));
    await back();
    await expectFocus(button('Suspend'));
    await expect.element(page.getByRole('status')).toHaveTextContent('left');
  });

  it('forgets the button once the page is left, as a page kept for Back holds nothing it showed', async () => {
    await show(<RolePage opening="preview" />);
    await press('Review');
    window.dispatchEvent(new Event('pagehide'));
    await back();
    await expectFocus(heading('The role'));
  });

  it('leaves the focus where the admin put it meanwhile', async () => {
    await show(<RolePage />);
    await press('Review');
    await back();
    button('Another').element().focus();
    await expectFocus(button('Another'));
  });
});

describe('a review whose save was refused, as the page is out of date', () => {
  it.each([true, false])(
    'gives the focus to the message that says so (the button is off: %s)',
    async (locksOnRefusal) => {
      await show(<RolePage locksOnRefusal={locksOnRefusal} />);
      await press('Review');
      await save(REFUSED);
      await expectFocus(page.getByRole('alert'));
      await expect
        .element(page.getByRole('alert'))
        .toHaveTextContent('The role changed.');
    }
  );

  it('leaves it in the step-up while that is open, and gives it to the message once the review is left', async () => {
    await show(<AskingPage />);
    await press('Suspend');
    await save(REFUSED);
    const dialog = page.getByRole('dialog');
    await expect.element(dialog.getByRole('alert')).toBeVisible();
    await expect.poll(() => dialog.element().contains(focused())).toBe(true);
    await userEvent.click(dialog.getByRole('button', { name: 'Cancel' }));
    await expectFocus(button('Save changes'));
    await back();
    await expectFocus(page.getByText('The client changed.'));
  });

  it('gives the focus to the button again when a later review is left', async () => {
    await show(<RolePage locksOnRefusal={false} />);
    await press('Review');
    await save(REFUSED);
    await expectFocus(page.getByRole('alert'));
    await press('Review');
    await back();
    await expectFocus(button('Review'));
  });
});

describe('a review whose change was saved', () => {
  it('leaves the focus to the message that says so', async () => {
    await show(<RolePage />);
    await press('Review');
    await save({ kind: 'done', status: 200, data: null });
    await expect.poll(() => focused()?.matches('[data-outcome]')).toBe(true);
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(focused()?.matches('[data-outcome]')).toBe(true);
  });
});
