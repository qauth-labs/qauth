import {
  ConfirmDialog,
  DiffBeforeSave,
  type DiffBeforeSaveProps,
} from '@qauth-labs/ui/interactive';
import { useState } from 'react';
import { describe, expect, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import {
  answerStepUp,
  button,
  expectRunning,
  field,
  link,
  loadPage,
  loseStepUp,
  main,
  posts,
  press,
  VIEW,
  walkPages,
} from '../testing/page-walk';
import { useSettingsStepUp } from './settings';

/**
 * The console's two dialogs of a change, in a page of their own (graphs/flows/admin: `settings-change`,
 * `typed-confirmation`): the diff before a save with its step-up, and the typed confirmation of a destructive action.
 * The components and the step-up's glue are the real ones; what the admin API and the step-up function answer is the
 * test's.
 */

// The answer of the action a page's dialog runs, which a test settles.
const action = vi.hoisted(() => ({
  settle: (_failure?: string): void => undefined,
}));

const run = (settled: (failure?: string) => void) => {
  action.settle = settled;
};
/** A page of the test, as {@link loadPage} takes one. */
const pageOf = (component: () => unknown) => ({
  options: { component },
  useLoaderData: () => undefined,
});
const alert = () => page.getByRole('alert');

// outside replay: each of the console's pages that saves is a flow of its own, whose replay takes one way through this
describe('admin.settings-change, on a page', () => {
  type Preview = DiffBeforeSaveProps['preview'];
  type Given = Readonly<Record<string, unknown>>;

  const OPERATION = 'realms.policies.update';
  const NOTE = 'Ticket OPS-12';
  const APPROVAL = 'https://operator.example/approvals/e6';
  const outcomes = vi.fn();
  const dialog = page.getByRole('dialog', { name: 'Approve this change' });
  const note = field('Note to the approver (optional)');
  /** What the dialog says of the last answer. */
  let why = '';

  const previewOf = (given: Given): Preview => {
    const saveClass = given['saveClass'] === 'security' ? 'security' : 'write';
    return {
      class: saveClass,
      approvalRequired: saveClass === 'security',
      twoAdmin: given['twoAdmin'] === 'mandatory' ? 'mandatory' : 'recommended',
      eligibleApprovers: 2,
      changes:
        given['changes'] === 'none'
          ? []
          : [
              {
                path: 'password.minLength',
                before: 15,
                after: 10,
                direction: 'loosening',
                class: saveClass,
                secret: false,
              },
            ],
    };
  };
  const settingsPage = (preview: Preview) => () => {
    const { stepUp, result } = useSettingsStepUp(VIEW.csrf, OPERATION, {
      path: { realmId: VIEW.selected.id },
      body: { password: { minLength: 10 } },
    });
    const [saving, setSaving] = useState(false);
    const [error, setError] = useState<{ readonly message: string }>();
    return (
      <main>
        <DiffBeforeSave
          preview={preview}
          labelOf={() => 'Minimum password length'}
          saving={saving}
          error={error}
          stepUp={stepUp}
          onCancel={() => outcomes('back to editing')}
          onSave={() => {
            setSaving(true);
            setError(undefined);
            run((failure) => {
              setSaving(false);
              if (failure === undefined) outcomes('saved');
              else setError({ message: failure });
            });
          }}
        />
        {result?.kind === 'done' ? <p>The change ran.</p> : null}
      </main>
    );
  };
  const failed = async (words: string, answer: () => Promise<void>) => {
    why = words;
    await answer();
  };
  /** The dialog is open over the diff, and says whose approval the change needs. */
  const asked = async (given: Given) => {
    await expect.element(dialog).toBeVisible();
    await expect
      .element(dialog)
      .toMatchTextContent(
        given['twoAdmin'] === 'mandatory'
          ? 'A second admin must approve it too.'
          : "A second admin's approval is recommended."
      );
  };
  const locked = async () => {
    await expect.element(note).toHaveAttribute('readonly');
    await expect.element(note).toHaveValue(NOTE);
  };

  walkPages('admin/settings-change', {
    open: (given) => {
      outcomes.mockReset();
      return loadPage(pageOf(settingsPage(previewOf(given))), undefined);
    },
    events: {
      SAVE: () => press('Save changes'),
      // The diff alone, on a page of the test's own: the review around it is `administration.tsx`'s.
      CANCEL: () => userEvent.click(button('Back to editing')),
      START: async () => {
        await userEvent.fill(note, NOTE);
        await press(/^(Continue to approval|Try again)$/);
      },
      CLOSE: async () => {
        // The dialog's own button: Cancel before the approval is filed, Close after.
        await userEvent.click(
          dialog.getByRole('button', { name: /^(Cancel|Close)$/ })
        );
      },
      DONE: async (given) => {
        if (given['saveClass'] !== 'security') return action.settle();
        const filed = posts().at(-1)?.['action'] === 'start';
        await answerStepUp(
          filed
            ? {
                kind: 'approval',
                approval: { approvalId: 'e6', approvalUrl: APPROVAL },
              }
            : { kind: 'done', status: 200, data: {} }
        );
      },
      'FAIL.refused': async (given) => {
        const words =
          given['saveClass'] === 'security'
            ? 'The admin API refused the operation (conflict).'
            : 'The realm changed since the preview.';
        await failed(words, async () => {
          if (given['saveClass'] !== 'security') return action.settle(words);
          await answerStepUp({
            kind: 'refused',
            status: 409,
            code: 'conflict',
            traceId: 'trace-1',
          });
        });
      },
      'FAIL.unanswered': async (given) => {
        if (given['saveClass'] === 'security')
          await failed('The console stopped answering', loseStepUp);
        else {
          why = 'The admin API did not answer.';
          action.settle(why);
        }
      },
      'FAIL.closed': () =>
        failed('The approval was declined', () =>
          answerStepUp({ kind: 'closed', reason: 'denied' })
        ),
      'FAIL.session': () =>
        failed('Your session ended.', () =>
          answerStepUp({ kind: 'signedOut' })
        ),
      'FAIL.freshSignIn': () =>
        answerStepUp({ kind: 'signInAgain', url: '/auth/login?fresh' }),
    },
    states: {
      reviewing: async (given) => {
        await expect.element(dialog).not.toBeInTheDocument();
        await expect.element(button('Back to editing')).toBeEnabled();
        if (given['changes'] === 'none') {
          expect(main()).toContain('Nothing to save: no setting changed.');
          await expect.element(button('Save changes')).toBeDisabled();
          return;
        }
        await expect.element(button('Save changes')).toBeEnabled();
        await expect
          .element(
            page.getByRole('table', { name: 'The changes this save makes' })
          )
          .toMatchTextContent('Minimum password length');
        expect(main()).toContain(
          given['saveClass'] === 'security'
            ? 'This save is a security change.'
            : 'This save needs no approval.'
        );
      },
      saving: async () => {
        await expect.element(button('Back to editing')).toBeDisabled();
        expect(alert().query()).toBeNull();
        expect(posts()).toEqual([]);
      },
      saveFailed: async () => {
        await expect
          .element(alert())
          .toMatchTextContent('The changes were not saved.');
        await expect.element(alert()).toMatchTextContent(why);
        await expect.element(button('Save changes')).toBeEnabled();
      },
      stepUpReady: async (given) => {
        await asked(given);
        await expect.element(note).toHaveValue('');
        await expect.element(button('Continue to approval')).toBeEnabled();
        expect(dialog.getByRole('alert').query()).toBeNull();
      },
      filingApproval: async (given) => {
        await asked(given);
        await expectRunning(OPERATION);
        expect(posts().at(-1)).toMatchObject({ reason: NOTE });
        await locked();
        await expect.element(dialog).toMatchTextContent('Filing the approval…');
        // Nothing closes the dialog while the approval is filed.
        await userEvent.keyboard('{Escape}');
        await expect.element(button('Cancel')).toBeDisabled();
      },
      waitingForApproval: async (given) => {
        await asked(given);
        await locked();
        await expect
          .element(dialog)
          .toMatchTextContent(
            given['twoAdmin'] === 'mandatory'
              ? 'Waiting for a second admin.'
              : 'Waiting for your approval.'
          );
        await expect
          .element(link('Open the approval page'))
          .toHaveAttribute('href', APPROVAL);
        await expect.element(button('Close')).toHaveFocus();
        await expect
          .poll(() => posts().at(-1))
          .toMatchObject({ action: 'continue', approvalId: 'e6' });
      },
      stepUpFailed: async (given) => {
        await asked(given);
        await expect
          .element(dialog.getByRole('alert'))
          .toMatchTextContent(
            why === 'The console stopped answering'
              ? 'The change may have been made.'
              : 'The change was not made.'
          );
        await expect.element(dialog.getByRole('alert')).toMatchTextContent(why);
        await expect.element(note).toHaveValue(NOTE);
        await expect.element(note).not.toHaveAttribute('readonly');
      },
      signInAgain: async () => {
        await expect.element(dialog).toMatchTextContent('Sign in again');
        await expect
          .element(link('Sign in again'))
          .toHaveAttribute('href', '/auth/login?fresh');
        expect(note.query()).toBeNull();
      },
      saved: async (given) => {
        await expect.element(dialog).not.toBeInTheDocument();
        if (given['saveClass'] === 'security')
          await expect.element(page.getByText('The change ran.')).toBeVisible();
        else expect(outcomes.mock.calls).toEqual([['saved']]);
      },
      backToEditing: () =>
        expect(outcomes.mock.calls).toEqual([['back to editing']]),
      leftWaiting: async () => {
        await expect.element(dialog).not.toBeInTheDocument();
        // The operation runs on: it still asks whether the approval was given.
        expect(posts().at(-1)).toMatchObject({ action: 'continue' });
        expect(main()).not.toContain('The change ran.');
      },
    },
    ways: [
      {
        what: 'saves nothing when nothing changed',
        given: { changes: 'none', saveClass: 'write', twoAdmin: 'recommended' },
        events: ['CANCEL'],
        ends: 'backToEditing',
      },
      {
        what: 'saves an ordinary change at once, after it failed twice',
        given: { changes: 'some', saveClass: 'write', twoAdmin: 'recommended' },
        events: [
          'SAVE',
          'FAIL.refused',
          'SAVE',
          'FAIL.unanswered',
          'SAVE',
          'DONE',
        ],
        ends: 'saved',
      },
      {
        what: 'goes back to the form after a save that failed',
        given: { changes: 'some', saveClass: 'write', twoAdmin: 'recommended' },
        events: ['SAVE', 'FAIL.refused', 'CANCEL'],
        ends: 'backToEditing',
      },
      {
        what: 'says each reason an approval could not be filed, and starts afresh',
        given: {
          changes: 'some',
          saveClass: 'security',
          twoAdmin: 'recommended',
        },
        events: [
          'SAVE',
          'CLOSE',
          'SAVE',
          'START',
          'FAIL.refused',
          'START',
          'FAIL.session',
          'START',
          'FAIL.unanswered',
          'CLOSE',
          'SAVE',
          'START',
          'FAIL.freshSignIn',
          'CLOSE',
        ],
        ends: 'reviewing',
      },
      {
        what: 'says each reason an approval did not run the change',
        given: {
          changes: 'some',
          saveClass: 'security',
          twoAdmin: 'mandatory',
        },
        events: [
          'SAVE',
          'START',
          'DONE',
          'FAIL.closed',
          'START',
          'DONE',
          'FAIL.refused',
          'START',
          'DONE',
          'FAIL.session',
          'START',
          'DONE',
          'FAIL.unanswered',
          'START',
          'DONE',
          'FAIL.freshSignIn',
        ],
        ends: 'signInAgain',
      },
      {
        what: 'closes the dialog while the approval waits',
        given: {
          changes: 'some',
          saveClass: 'security',
          twoAdmin: 'mandatory',
        },
        events: ['SAVE', 'START', 'DONE', 'CLOSE'],
        ends: 'leftWaiting',
      },
      ...(['recommended', 'mandatory'] as const).map((twoAdmin) => ({
        what: `runs an approved change once (a second admin ${twoAdmin})`,
        given: { changes: 'some', saveClass: 'security', twoAdmin },
        events: ['SAVE', 'START', 'DONE', 'DONE'],
        ends: 'saved',
      })),
    ],
  });
});

// outside replay: each of the console's pages that deletes is a flow of its own, whose replay takes one way through this
describe('admin.typed-confirmation, on a page', () => {
  const ran = vi.fn();
  const dialog = page.getByRole('alertdialog', {
    name: 'Delete the realm example?',
  });
  const phrase = field('Type example to confirm');
  const confirm = dialog.getByRole('button', { name: 'Delete realm' });
  const cancel = dialog.getByRole('button', { name: 'Cancel' });
  let typed = '';
  let why = '';

  const destructivePage = () => {
    const [open, setOpen] = useState(false);
    const [pending, setPending] = useState(false);
    const [error, setError] = useState<{ readonly message: string }>();
    const close = () => {
      setOpen(false);
      setError(undefined);
    };
    return (
      <main>
        <button type="button" onClick={() => setOpen(true)}>
          Delete realm
        </button>
        {open ? (
          <ConfirmDialog
            title="Delete the realm example?"
            phrase="example"
            confirmLabel="Delete realm"
            pending={pending}
            error={error}
            onCancel={close}
            onConfirm={() => {
              ran();
              setPending(true);
              run((failure) => {
                setPending(false);
                if (failure === undefined) close();
                else setError({ message: failure });
              });
            }}
          >
            <p>Its users, clients, keys and events are deleted.</p>
          </ConfirmDialog>
        ) : null}
      </main>
    );
  };
  const fail = (words: string) => {
    why = words;
    action.settle(words);
  };

  walkPages('admin/typed-confirmation', {
    open: () => {
      ran.mockReset();
      return loadPage(pageOf(destructivePage), undefined);
    },
    events: {
      OPEN: async () => {
        typed = '';
        await press('Delete realm');
      },
      TYPE: async () => {
        // Neither a part of the phrase nor Enter on it runs the action.
        const before = ran.mock.calls.length;
        await userEvent.fill(phrase, 'exampl');
        await userEvent.keyboard('{Enter}');
        await expect.element(confirm).toBeDisabled();
        expect(ran).toHaveBeenCalledTimes(before);
        typed = 'example';
        await userEvent.fill(phrase, typed);
      },
      CONFIRM: () => userEvent.click(confirm),
      CANCEL: () => userEvent.click(cancel),
      'FAIL.refused': () => fail('The realm has live sessions.'),
      'FAIL.unanswered': () => fail('The admin API did not answer.'),
      DONE: () => action.settle(),
    },
    states: {
      pageShown: async () => {
        await expect.element(dialog).not.toBeInTheDocument();
        await expect.element(button('Delete realm')).toBeEnabled();
      },
      confirming: async () => {
        await expect.element(dialog).toBeVisible();
        await expect.element(phrase).toHaveFocus();
        await expect.element(phrase).toHaveValue(typed);
        await expect.element(cancel).toBeEnabled();
        if (typed === '') await expect.element(confirm).toBeDisabled();
        else await expect.element(confirm).toBeEnabled();
        expect(dialog.getByRole('alert').query()).toBeNull();
      },
      acting: async () => {
        await expect.element(phrase).toHaveAttribute('readonly');
        await expect.element(cancel).toBeDisabled();
        const before = ran.mock.calls.length;
        expect(before).toBeGreaterThan(0);
        await userEvent.keyboard('{Escape}');
        await expect.element(dialog).toBeVisible();
        expect(ran).toHaveBeenCalledTimes(before);
      },
      actFailed: async () => {
        await expect
          .element(dialog.getByRole('alert'))
          .toHaveTextContent(`It was not done.${why}`);
        await expect.element(phrase).toHaveValue(typed);
        await expect.element(confirm).toBeEnabled();
      },
      done: async () => {
        await expect.element(dialog).not.toBeInTheDocument();
        expect(ran).toHaveBeenCalledOnce();
      },
    },
    ways: [
      {
        what: 'cancels, and asks for the phrase again',
        events: ['OPEN', 'TYPE', 'CANCEL', 'OPEN'],
        ends: 'confirming',
      },
      {
        what: 'says why it was not done, twice, and is left',
        events: [
          'OPEN',
          'TYPE',
          'CONFIRM',
          'FAIL.refused',
          'TYPE',
          'CONFIRM',
          'FAIL.unanswered',
          'CANCEL',
        ],
        ends: 'pageShown',
      },
      {
        what: 'runs the action once',
        events: ['OPEN', 'TYPE', 'CONFIRM', 'DONE'],
        ends: 'done',
      },
    ],
  });
});
