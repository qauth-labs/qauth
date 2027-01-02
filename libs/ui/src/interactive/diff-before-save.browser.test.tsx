import { useState } from 'react';
import { assert, describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import {
  type ChangePreviewData,
  DiffBeforeSave,
  type DiffBeforeSaveProps,
} from './diff-before-save';
import type { StepUpState } from './step-up-dialog';

/** A loosening change, as the admin API's preview answers it: security, with an approval. */
const LOOSENING: ChangePreviewData = {
  class: 'security',
  approvalRequired: true,
  twoAdmin: 'recommended',
  eligibleApprovers: 2,
  changes: [
    {
      path: 'password.minLength',
      before: 15,
      after: 10,
      direction: 'loosening',
      class: 'security',
      secret: false,
    },
  ],
};

/** A tightening change: a write, with no approval. */
const TIGHTENING: ChangePreviewData = {
  class: 'write',
  approvalRequired: false,
  twoAdmin: null,
  eligibleApprovers: null,
  changes: [
    {
      path: 'password.minLength',
      before: 15,
      after: 20,
      direction: 'tightening',
      class: 'write',
      secret: false,
    },
  ],
};
const [CHANGE] = TIGHTENING.changes;
assert.isDefined(CHANGE);

const LABELS: Record<string, string> = {
  'password.minLength': 'Minimum password length',
  'mail.fromName': 'Sender name',
  'mail.smtp.password': 'SMTP password',
};

const table = page.getByRole('table', { name: 'The changes this save makes' });
const saveButton = page.getByRole('button', { name: 'Save changes' });
const dialog = page.getByRole('dialog');
const continueButton = page.getByRole('button', {
  name: 'Continue to approval',
});

async function renderDiff(
  preview: ChangePreviewData,
  props: Partial<DiffBeforeSaveProps> = {}
) {
  const onSave = vi.fn();
  const onStart = vi.fn();
  const onCancel = vi.fn();
  const state: StepUpState = { kind: 'ready' };
  const screen = await render(
    <DiffBeforeSave
      preview={preview}
      labelOf={(path) => LABELS[path]}
      onSave={onSave}
      onCancel={onCancel}
      stepUp={{ state, onStart }}
      {...props}
    />
  );
  return { screen, onSave, onStart, onCancel };
}

describe('DiffBeforeSave', () => {
  it('lists only the changed fields, masks secret values and marks each class', async () => {
    await renderDiff({
      class: 'security',
      approvalRequired: true,
      twoAdmin: 'mandatory',
      eligibleApprovers: 1,
      changes: [
        {
          path: 'password.minLength',
          before: 15,
          after: 20,
          direction: 'tightening',
          class: 'write',
          secret: false,
        },
        {
          path: 'mail.fromName',
          before: 'QAuth',
          after: 'Example',
          direction: 'neutral',
          class: 'write',
          secret: false,
        },
        {
          path: 'mail.smtp.password',
          // A preview never carries a secret's value; one passed by mistake is masked all the same.
          before: 'set',
          after: 'the-new-smtp-password',
          direction: 'loosening',
          class: 'security',
          secret: true,
        },
      ],
    });
    await expect.element(table).toBeVisible();
    // Only the changed fields: one row each, none for the settings the preview does not list.
    expect(
      table
        .getByRole('rowheader')
        .elements()
        .map((header) => header.textContent)
    ).toEqual(['Minimum password length', 'Sender name', 'SMTP password']);
    const rows = table.getByRole('row').elements().slice(1);
    expect(rows.map((row) => row.getAttribute('data-direction'))).toEqual([
      'tightening',
      'neutral',
      'loosening',
    ]);
    expect(rows.map((row) => row.getAttribute('data-class'))).toEqual([
      'write',
      'write',
      'security',
    ]);
    const cells = rows.map((row) =>
      page
        .elementLocator(row)
        .getByRole('cell')
        .elements()
        .map((cell) => cell.textContent)
    );
    expect(cells).toEqual([
      ['15', '20', 'TightensOrdinary change'],
      ['QAuth', 'Example', 'NeitherOrdinary change'],
      ['Set', 'Set', 'LoosensSecurity change'],
    ]);
    expect(document.body.textContent).not.toContain('the-new-smtp-password');
    await expect
      .element(page.getByRole('status'))
      .toMatchTextContent('A second admin must approve it too.');
  });

  it.each([
    [3, 'It stops 3 running agents at once.'],
    [1, 'It stops 1 running agent at once.'],
    [0, 'It stops no running agent.'],
  ])(
    'says that the save stops %i running agents, where the preview counts them',
    async (endingAgentNodes, text) => {
      await renderDiff({ ...LOOSENING, endingAgentNodes });
      await expect.element(page.getByRole('status')).toMatchTextContent(text);
    }
  );

  it('says nothing of running agents where the preview does not count them', async () => {
    await renderDiff(LOOSENING);
    await expect.element(table).toBeVisible();
    expect(document.body.textContent).not.toContain('running agent');
  });

  it('shows a field with no label by its path', async () => {
    await renderDiff({
      ...TIGHTENING,
      changes: [{ ...CHANGE, path: 'bruteForce.maxAttempts' }],
    });
    await expect
      .element(page.getByRole('rowheader'))
      .toHaveTextContent('bruteForce.maxAttempts');
  });

  it('opens the step-up dialog for a loosening change, and saves nothing itself', async () => {
    const { onSave } = await renderDiff(LOOSENING);
    await expect
      .element(page.getByRole('status'))
      .toMatchTextContent('This save is a security change.');
    await userEvent.click(saveButton);
    await expect
      .element(page.getByRole('dialog', { name: 'Approve this change' }))
      .toBeVisible();
    expect(onSave).not.toHaveBeenCalled();
  });

  it('saves a tightening change at once, with no step-up dialog', async () => {
    const { onSave } = await renderDiff(TIGHTENING);
    await expect
      .element(page.getByRole('status'))
      .toHaveTextContent('This save needs no approval.');
    await userEvent.click(saveButton);
    expect(onSave).toHaveBeenCalledOnce();
    await expect.element(dialog).not.toBeInTheDocument();
  });

  it('takes the server’s word: a security change of any direction steps up, a loosening write does not', async () => {
    // A tightening the server classes as security (an any-change setting) steps up …
    const first = await renderDiff({
      ...TIGHTENING,
      class: 'security',
      approvalRequired: true,
      twoAdmin: 'recommended',
      eligibleApprovers: 1,
    });
    await userEvent.click(saveButton);
    await expect.element(dialog).toBeVisible();
    expect(first.onSave).not.toHaveBeenCalled();
    await first.screen.unmount();

    // … and a loosening the server classes as an ordinary write saves at once.
    const second = await renderDiff({
      ...TIGHTENING,
      changes: [{ ...CHANGE, direction: 'loosening' }],
    });
    await userEvent.click(saveButton);
    expect(second.onSave).toHaveBeenCalledOnce();
    await expect.element(dialog).not.toBeInTheDocument();
  });

  it('closes the dialog once the operation ran, and opens a fresh step-up on the next Save', async () => {
    const onOpen = vi.fn();
    function Page() {
      // The last step-up failed: the page starts a fresh one when Save opens the dialog.
      const [state, setState] = useState<StepUpState | null>({
        kind: 'failed',
        message: 'The approval was declined.',
      });
      return (
        <DiffBeforeSave
          preview={LOOSENING}
          onSave={() => undefined}
          onCancel={() => undefined}
          stepUp={{
            state,
            onStart: () => setState(null),
            onOpen: () => {
              onOpen();
              setState({ kind: 'ready' });
            },
          }}
        />
      );
    }
    await render(<Page />);
    const save = saveButton.element();
    await userEvent.click(save);
    await expect.element(continueButton).toBeVisible();
    expect(onOpen).toHaveBeenCalledOnce();
    await expect.element(page.getByRole('alert')).not.toBeInTheDocument();
    await userEvent.click(continueButton);
    await expect.element(dialog).not.toBeInTheDocument();
    await expect.element(save).toHaveFocus();
    await userEvent.click(save);
    await expect.element(continueButton).toBeVisible();
    expect(onOpen).toHaveBeenCalledTimes(2);
  });

  it('starts the step-up with the note, and gives the focus back to Save when it closes', async () => {
    const { onStart } = await renderDiff(LOOSENING);
    const save = saveButton.element();
    await userEvent.click(save);
    await userEvent.type(
      page.getByRole('textbox', { name: 'Note to the approver (optional)' }),
      '  Ticket OPS-12: the vendor’s app cannot meet 15.  '
    );
    await userEvent.click(continueButton);
    expect(onStart).toHaveBeenCalledWith(
      'Ticket OPS-12: the vendor’s app cannot meet 15.'
    );
    await userEvent.click(page.getByRole('button', { name: 'Cancel' }));
    await expect.element(dialog).not.toBeInTheDocument();
    await expect.element(save).toHaveFocus();
  });

  it('says when nothing changed, and offers no save', async () => {
    await renderDiff({ ...TIGHTENING, changes: [] });
    await expect.element(saveButton).toBeDisabled();
    await expect.element(page.getByRole('table')).not.toBeInTheDocument();
    expect(document.body.textContent).toContain(
      'Nothing to save: no setting changed.'
    );
  });

  it('shows a save in progress and a failed save', async () => {
    await renderDiff(TIGHTENING, {
      saving: true,
      error: { message: 'The realm changed meanwhile.', traceId: 't-1' },
    });
    await expect.element(saveButton).toHaveAttribute('aria-busy', 'true');
    const alert = page.getByRole('alert');
    await expect
      .element(alert)
      .toMatchTextContent('The changes were not saved.');
    await expect
      .element(alert)
      .toMatchTextContent('The realm changed meanwhile.');
    await expect.element(alert).toMatchTextContent('Trace ID: t-1');
  });
});
