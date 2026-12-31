import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { ActionResult } from '../server/account-actions';
import { type ActionPost, ResumedAction } from './account-action';
import { RecoveryCodesPage } from './recovery-codes';
import {
  type ConsoleRecoveryCodes,
  PREVIEW_RECOVERY_CODES,
  RECOVERY_CODES_FILE_NAME,
  type RecoveryCodeSet,
} from './recovery-codes-data';

const en = translatorFor('en');

const CODES: ConsoleRecoveryCodes = {
  remaining: 2,
  issuedAt: '2026-10-02T09:30:00Z',
  secondFactor: true,
};

const DONE: ActionResult = {
  kind: 'done',
  name: 'recoveryCodes.regenerate',
  data: PREVIEW_RECOVERY_CODES,
};

/** A set made a second after {@link DONE}'s, which it replaced. */
const LATER: RecoveryCodeSet = {
  codes: PREVIEW_RECOVERY_CODES.codes.map((code) =>
    code.split('').reverse().join('')
  ),
  issuedAt: '2026-12-21T09:30:01Z',
};

beforeEach(() =>
  window.history.replaceState(null, '', '/security/recovery-codes')
);

/** The action route answering each post with the next of `results`, and what it was sent. */
function answering(...results: ActionResult[]) {
  const bodies: Record<string, unknown>[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (_url: string, init: RequestInit) => {
      bodies.push(JSON.parse(String(init.body)) as Record<string, unknown>);
      const result = results[Math.min(bodies.length, results.length) - 1];
      return new Response(JSON.stringify(result), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    })
  );
  return bodies;
}

/** An answer held back until the test lets it go. */
function heldBack() {
  let settle: (() => void) | undefined;
  const promise = new Promise<void>((resolve) => {
    settle = resolve;
  });
  return { promise, resolve: () => settle?.() };
}

async function renderPage(codes: ConsoleRecoveryCodes = CODES) {
  await render(
    <I18nProvider locale="en">
      <RecoveryCodesPage codes={codes} csrf="check" />
    </I18nProvider>
  );
}

const open = page.getByRole('button', {
  name: en.t('account.recovery-codes.regenerate.button'),
});
const dialog = page.getByRole('alertdialog');
const confirm = dialog.getByRole('button', {
  name: en.t('account.recovery-codes.regenerate.confirm'),
});
const done = page.getByRole('button', {
  name: en.t('account.recovery-codes.sheet.done'),
});
const savedBox = page.getByRole('checkbox', {
  name: en.t('account.recovery-codes.sheet.confirm'),
});
const shownCodes = () =>
  [...document.querySelectorAll('[data-codes] li')].map(
    (item) => item.textContent
  );
const sheetHeading = () =>
  document.querySelector('[data-recovery-code-sheet] h2');

/** Make a new set through the dialog. */
async function regenerate() {
  await userEvent.click(open);
  await userEvent.click(confirm);
}

describe('the recovery codes page', () => {
  it('says few codes are left, and never shows one', async () => {
    await renderPage();
    expect(document.body.textContent).toContain(
      en.t('account.security.recovery-codes.status', { count: 2 })
    );
    expect(document.body.textContent).toContain(
      en.t('account.recovery-codes.few-left', { count: 2 })
    );
    expect(document.querySelector('[data-codes]')).toBeNull();
  });

  it('makes a new set after asking first, shows it once with its heading focused, and counts it', async () => {
    const bodies = answering(DONE);
    await renderPage();
    await userEvent.click(open);
    await expect
      .element(dialog)
      .toMatchTextContent(en.t('account.recovery-codes.regenerate.body'));
    await userEvent.click(confirm);
    await expect.element(dialog).not.toBeInTheDocument();
    expect(bodies.map((body) => [body['name'], body['input']])).toEqual([
      ['recoveryCodes.regenerate', undefined],
    ]);
    await expect.poll(shownCodes).toEqual([...PREVIEW_RECOVERY_CODES.codes]);
    await expect.poll(() => document.activeElement).toBe(sheetHeading());
    expect(document.body.textContent).toContain(
      en.t('account.security.recovery-codes.status', { count: 10 })
    );
    expect(document.body.textContent).not.toContain(
      en.t('account.recovery-codes.few-left', { count: 2 })
    );
  });

  it('forgets the codes once the person confirms they saved them, and says so', async () => {
    answering(DONE);
    await renderPage();
    await regenerate();
    await expect.poll(shownCodes).toHaveLength(10);
    await userEvent.click(done);
    await expect
      .poll(
        () => document.querySelector('#recovery-codes-saved-error')?.textContent
      )
      .toBe(en.t('account.recovery-codes.sheet.confirm-needed'));
    expect(shownCodes()).toHaveLength(10);
    await userEvent.click(savedBox);
    await userEvent.click(done);
    await expect.poll(() => document.querySelector('[data-codes]')).toBeNull();
    expect(document.body.innerHTML).not.toContain(
      PREVIEW_RECOVERY_CODES.codes[0]
    );
    const saved = document.querySelector('[data-recovery-codes-saved]');
    expect(saved?.textContent).toBe(en.t('account.recovery-codes.saved'));
    await expect.poll(() => document.activeElement).toBe(saved);
  });

  it('shows a second set as a sheet of its own: its box unticked, its heading focused', async () => {
    const second = {
      ...PREVIEW_RECOVERY_CODES,
      codes: PREVIEW_RECOVERY_CODES.codes.map((code) =>
        code.split('').reverse().join('')
      ),
    };
    answering(DONE, {
      kind: 'done',
      name: 'recoveryCodes.regenerate',
      data: second,
    });
    await renderPage();
    await regenerate();
    await expect.poll(shownCodes).toHaveLength(10);
    await userEvent.click(savedBox);
    await expect.element(savedBox).toBeChecked();
    await regenerate();
    await expect.poll(shownCodes).toEqual(second.codes);
    await expect.element(savedBox).not.toBeChecked();
    await expect.poll(() => document.activeElement).toBe(sheetHeading());
  });

  it('forgets the codes when the page is left, so no back-forward copy keeps them', async () => {
    answering(DONE);
    await renderPage();
    await regenerate();
    // The heading takes the focus once the sheet's effects ran, the listener's among them.
    await expect.poll(() => document.activeElement?.matches('h2')).toBe(true);
    expect(shownCodes()).toHaveLength(10);
    window.dispatchEvent(new Event('pagehide'));
    // At once: the page may be frozen as soon as the event is handled.
    expect(document.querySelector('[data-codes]')).toBeNull();
  });

  it('downloads the codes as a text file the page makes itself, one a line', async () => {
    answering(DONE);
    const made: Blob[] = [];
    vi.spyOn(URL, 'createObjectURL').mockImplementation((blob) => {
      made.push(blob as Blob);
      return 'blob:check';
    });
    vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);
    const clicked: HTMLAnchorElement[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
      this: HTMLAnchorElement
    ) {
      clicked.push(this);
    });
    await renderPage();
    await regenerate();
    await expect.poll(shownCodes).toHaveLength(10);
    await userEvent.click(
      page.getByRole('button', {
        name: en.t('account.recovery-codes.sheet.download'),
      })
    );
    await expect.poll(() => clicked).toHaveLength(1);
    expect(
      clicked.map((link) => [link.download, link.getAttribute('href')])
    ).toEqual([[RECOVERY_CODES_FILE_NAME, 'blob:check']]);
    expect(await made[0]?.text()).toBe(
      `${PREVIEW_RECOVERY_CODES.codes.join('\n')}\n`
    );
    // The link is gone from the page once used.
    expect(document.querySelector('a[download]')).toBeNull();
  });

  it('says a refusal in the dialog', async () => {
    answering({
      kind: 'refused',
      status: 409,
      code: 'conflict',
      name: 'recoveryCodes.regenerate',
    });
    await renderPage();
    await regenerate();
    await expect
      .element(dialog)
      .toMatchTextContent(en.t('account.recovery-codes.conflict'));
    expect(document.querySelector('[data-codes]')).toBeNull();
  });

  it('shows the set a new sign-in made, on the page it came back to', async () => {
    window.history.replaceState(
      null,
      '',
      '/security/recovery-codes?resume=AAAAAAAAAAAAAAAAAAAAAA'
    );
    const post = vi.fn<ActionPost>(async () => DONE);
    await render(
      <I18nProvider locale="en">
        <ResumedAction csrf="check" post={post} navigate={vi.fn()}>
          <RecoveryCodesPage codes={CODES} csrf="check" />
        </ResumedAction>
      </I18nProvider>
    );
    await expect.poll(shownCodes).toEqual([...PREVIEW_RECOVERY_CODES.codes]);
    expect(document.querySelector('[data-resumed-action]')).toBeNull();
  });

  it('asks once the person signed in again, and shows the new set when they confirm (#1838)', async () => {
    const id = 'AAAAAAAAAAAAAAAAAAAAAA';
    window.history.replaceState(
      null,
      '',
      `/security/recovery-codes?resume=${id}`
    );
    const navigate = vi.fn();
    const post = vi.fn<ActionPost>(async (body) =>
      body['confirmed'] === true
        ? DONE
        : {
            kind: 'confirm',
            id,
            name: 'recoveryCodes.regenerate',
            page: `/security/recovery-codes?resume=${id}`,
          }
    );
    await render(
      <I18nProvider locale="en">
        <ResumedAction csrf="check" post={post} navigate={navigate}>
          <RecoveryCodesPage codes={CODES} csrf="check" />
        </ResumedAction>
      </I18nProvider>
    );
    const yes = page.getByRole('button', {
      name: en.t('account.action.confirm.yes'),
    });
    await expect.element(yes).toBeVisible();
    expect(shownCodes()).toEqual([]);
    expect(document.body.textContent).toContain(
      en.t('account.action.confirm.what.recovery-codes')
    );

    await userEvent.click(yes);

    await expect.poll(shownCodes).toEqual([...PREVIEW_RECOVERY_CODES.codes]);
    expect(post).toHaveBeenLastCalledWith({
      csrf: 'check',
      returnTo: '/security/recovery-codes',
      action: 'resume',
      id,
      confirmed: true,
    });
    expect(document.querySelector('[data-resumed-action]')).toBeNull();
    expect(navigate).not.toHaveBeenCalled();
  });

  it.each(['still shown', 'saved already'] as const)(
    'shows the set the resume made in place of the page’s own, %s, which it stopped (#1838)',
    async (own) => {
      const id = 'AAAAAAAAAAAAAAAAAAAAAA';
      const address = `/security/recovery-codes?resume=${id}`;
      window.history.replaceState(null, '', address);
      const later = LATER;
      answering(DONE);
      const post = vi.fn<ActionPost>(async (body) =>
        body['confirmed'] === true
          ? { kind: 'done', name: 'recoveryCodes.regenerate', data: later }
          : {
              kind: 'confirm',
              id,
              name: 'recoveryCodes.regenerate',
              page: address,
            }
      );
      await render(
        <I18nProvider locale="en">
          <ResumedAction csrf="check" post={post} navigate={vi.fn()}>
            <RecoveryCodesPage codes={CODES} csrf="check" />
          </ResumedAction>
        </I18nProvider>
      );
      const yes = page.getByRole('button', {
        name: en.t('account.action.confirm.yes'),
      });
      await expect.element(yes).toBeVisible();
      // The page's own button, while the shell still asks.
      await regenerate();
      await expect.poll(shownCodes).toEqual([...PREVIEW_RECOVERY_CODES.codes]);
      await userEvent.click(savedBox);
      if (own === 'saved already') {
        await userEvent.click(done);
        await expect.poll(shownCodes).toEqual([]);
      }

      await userEvent.click(yes);

      await expect.poll(shownCodes).toEqual(later.codes);
      await expect.element(savedBox).not.toBeChecked();
      expect(document.querySelector('[data-recovery-codes-saved]')).toBeNull();
      await expect.poll(() => document.activeElement).toBe(sheetHeading());
    }
  );

  it.each([
    {
      what: 'keeps its own set when the resume’s older one is answered late',
      own: LATER,
      resumed: PREVIEW_RECOVERY_CODES,
      first: 'own',
    },
    {
      what: 'keeps the resume’s set when its own older one is answered late',
      own: PREVIEW_RECOVERY_CODES,
      resumed: LATER,
      first: 'resumed',
    },
  ] as const)('$what (#1838)', async ({ own, resumed, first }) => {
    const id = 'AAAAAAAAAAAAAAAAAAAAAA';
    const address = `/security/recovery-codes?resume=${id}`;
    window.history.replaceState(null, '', address);
    const name = 'recoveryCodes.regenerate';
    const answers = {
      own: heldBack(),
      resumed: heldBack(),
    };
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        await answers.own.promise;
        return Response.json({ kind: 'done', name, data: own });
      })
    );
    const post = vi.fn<ActionPost>(async (body) => {
      if (body['confirmed'] !== true)
        return { kind: 'confirm', id, name, page: address };
      await answers.resumed.promise;
      return { kind: 'done', name, data: resumed };
    });
    await render(
      <I18nProvider locale="en">
        <ResumedAction csrf="check" post={post} navigate={vi.fn()}>
          <RecoveryCodesPage codes={CODES} csrf="check" />
        </ResumedAction>
      </I18nProvider>
    );
    // Both are on their way before either is answered.
    await userEvent.click(
      page.getByRole('button', { name: en.t('account.action.confirm.yes') })
    );
    await regenerate();

    answers[first].resolve();
    await expect.poll(shownCodes).toEqual([...LATER.codes]);
    answers[first === 'own' ? 'resumed' : 'own'].resolve();

    // Both answers are in: the shell says nothing more, and the dialog is gone.
    await expect
      .poll(() =>
        document.querySelector('[data-resumed-action], [role="alertdialog"]')
      )
      .toBeNull();
    expect(shownCodes()).toEqual([...LATER.codes]);
    // Once saved, the older one does not come back either.
    await userEvent.click(savedBox);
    await userEvent.click(done);
    await expect.poll(shownCodes).toEqual([]);
  });

  it('says the first set comes with a first passkey or app, for an account with neither', async () => {
    await renderPage({ remaining: 0, issuedAt: null, secondFactor: false });
    expect(document.body.textContent).toContain(
      en.t('account.recovery-codes.none')
    );
    expect(document.querySelector('[data-regenerate]')).toBeNull();
  });
});
