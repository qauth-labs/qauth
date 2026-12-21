// @vitest-environment jsdom
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';

import type { ActionResult } from '../server/account-actions';
import { type ActionPost, ResumedAction } from './account-action';
import { RecoveryCodesPage } from './recovery-codes';
import {
  type ConsoleRecoveryCodes,
  PREVIEW_RECOVERY_CODES,
  RECOVERY_CODES_FILE_NAME,
} from './recovery-codes-data';

// Opt into React's act() environment so effects flush synchronously.
(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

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

let container: HTMLDivElement;
let root: Root;

beforeEach(() => {
  container = document.createElement('div');
  document.body.append(container);
  root = createRoot(container);
  window.history.replaceState(null, '', '/security/recovery-codes');
});

afterEach(() => {
  act(() => root.unmount());
  container.remove();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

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

async function renderPage(codes: ConsoleRecoveryCodes = CODES) {
  await act(async () => {
    root.render(
      <I18nProvider locale="en">
        <RecoveryCodesPage codes={codes} csrf="check" />
      </I18nProvider>
    );
  });
  await settle();
}

/** The button whose text is `text`, in `scope`. */
function button(text: string, scope: ParentNode = document): HTMLButtonElement {
  const found = [...scope.querySelectorAll('button')].find(
    (candidate) => candidate.textContent?.trim() === text
  );
  if (found === undefined) throw new Error(`no button "${text}"`);
  return found;
}

async function press(element: HTMLElement) {
  await act(async () => {
    element.focus();
    element.click();
  });
  await settle();
}

/** Let the page's effects and the dialog's frames run. */
async function settle() {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 50));
  });
}

const alertDialogOf = () => document.querySelector<HTMLElement>('[role="alertdialog"]');
const shownCodes = () =>
  [...container.querySelectorAll('[data-codes] li')].map((item) => item.textContent);

/** Make a new set through the dialog. */
async function regenerate() {
  await press(button(en.t('account.recovery-codes.regenerate.button')));
  await press(
    button(en.t('account.recovery-codes.regenerate.confirm'), alertDialogOf() ?? document)
  );
}

describe('the recovery codes page', () => {
  it('says few codes are left, and never shows one', async () => {
    await renderPage();
    expect(container.textContent).toContain(
      en.t('account.security.recovery-codes.status', { count: 2 })
    );
    expect(container.textContent).toContain(en.t('account.recovery-codes.few-left', { count: 2 }));
    expect(container.querySelector('[data-codes]')).toBeNull();
  });

  it('makes a new set after asking first, shows it once with its heading focused, and counts it', async () => {
    const bodies = answering(DONE);
    await renderPage();
    await press(button(en.t('account.recovery-codes.regenerate.button')));
    expect(alertDialogOf()?.textContent).toContain(en.t('account.recovery-codes.regenerate.body'));
    await press(
      button(en.t('account.recovery-codes.regenerate.confirm'), alertDialogOf() ?? document)
    );
    expect(bodies.map((body) => [body['name'], body['input']])).toEqual([
      ['recoveryCodes.regenerate', undefined],
    ]);
    expect(alertDialogOf()).toBeNull();
    await vi.waitFor(() => expect(shownCodes()).toEqual([...PREVIEW_RECOVERY_CODES.codes]));
    const heading = container.querySelector('[data-recovery-code-sheet] h2');
    await vi.waitFor(() => expect(document.activeElement).toBe(heading));
    expect(container.textContent).toContain(
      en.t('account.security.recovery-codes.status', { count: 10 })
    );
    expect(container.textContent).not.toContain(
      en.t('account.recovery-codes.few-left', { count: 2 })
    );
  });

  it('forgets the codes once the person confirms they saved them, and says so', async () => {
    answering(DONE);
    await renderPage();
    await regenerate();
    await vi.waitFor(() => expect(shownCodes()).toHaveLength(10));
    await press(button(en.t('account.recovery-codes.sheet.done')));
    expect(container.querySelector('#recovery-codes-saved-error')?.textContent).toBe(
      en.t('account.recovery-codes.sheet.confirm-needed')
    );
    expect(shownCodes()).toHaveLength(10);
    await press(container.querySelector<HTMLInputElement>('#recovery-codes-saved') as HTMLElement);
    await press(button(en.t('account.recovery-codes.sheet.done')));
    expect(container.querySelector('[data-codes]')).toBeNull();
    expect(container.innerHTML).not.toContain(PREVIEW_RECOVERY_CODES.codes[0]);
    const saved = container.querySelector('[data-recovery-codes-saved]');
    expect(saved?.textContent).toBe(en.t('account.recovery-codes.saved'));
    await vi.waitFor(() => expect(document.activeElement).toBe(saved));
  });

  it('shows a second set as a sheet of its own: its box unticked, its heading focused', async () => {
    const second = {
      ...PREVIEW_RECOVERY_CODES,
      codes: PREVIEW_RECOVERY_CODES.codes.map((code) => code.split('').reverse().join('')),
    };
    answering(DONE, { kind: 'done', name: 'recoveryCodes.regenerate', data: second });
    await renderPage();
    await regenerate();
    await vi.waitFor(() => expect(shownCodes()).toHaveLength(10));
    await press(container.querySelector<HTMLInputElement>('#recovery-codes-saved') as HTMLElement);
    expect(container.querySelector<HTMLInputElement>('#recovery-codes-saved')?.checked).toBe(true);
    await regenerate();
    await vi.waitFor(() => expect(shownCodes()).toEqual(second.codes));
    expect(container.querySelector<HTMLInputElement>('#recovery-codes-saved')?.checked).toBe(false);
    const heading = container.querySelector('[data-recovery-code-sheet] h2');
    await vi.waitFor(() => expect(document.activeElement).toBe(heading));
  });

  it('forgets the codes when the page is left, so no back-forward copy keeps them', async () => {
    answering(DONE);
    await renderPage();
    await regenerate();
    await vi.waitFor(() => expect(shownCodes()).toHaveLength(10));
    await act(async () => {
      window.dispatchEvent(new Event('pagehide'));
    });
    expect(container.querySelector('[data-codes]')).toBeNull();
  });

  it('downloads the codes as a text file the page makes itself, one a line', async () => {
    answering(DONE);
    const made: Blob[] = [];
    const urls = URL as unknown as Record<string, unknown>;
    const kept = { create: urls['createObjectURL'], revoke: urls['revokeObjectURL'] };
    urls['createObjectURL'] = (blob: Blob) => {
      made.push(blob);
      return 'blob:check';
    };
    urls['revokeObjectURL'] = () => undefined;
    onTestFinished(() => {
      urls['createObjectURL'] = kept.create;
      urls['revokeObjectURL'] = kept.revoke;
    });
    const clicked: HTMLAnchorElement[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
      this: HTMLAnchorElement
    ) {
      clicked.push(this);
    });
    await renderPage();
    await regenerate();
    await vi.waitFor(() => expect(shownCodes()).toHaveLength(10));
    await press(button(en.t('account.recovery-codes.sheet.download')));
    expect(clicked.map((link) => [link.download, link.getAttribute('href')])).toEqual([
      [RECOVERY_CODES_FILE_NAME, 'blob:check'],
    ]);
    expect(await made[0]?.text()).toBe(`${PREVIEW_RECOVERY_CODES.codes.join('\n')}\n`);
    // The link is gone from the page once used.
    expect(document.querySelector('a[download]')).toBeNull();
  });

  it('says a refusal in the dialog', async () => {
    answering({ kind: 'refused', status: 409, code: 'conflict', name: 'recoveryCodes.regenerate' });
    await renderPage();
    await regenerate();
    expect(alertDialogOf()?.textContent).toContain(en.t('account.recovery-codes.conflict'));
    expect(container.querySelector('[data-codes]')).toBeNull();
  });

  it('shows the set a new sign-in made, on the page it came back to', async () => {
    window.history.replaceState(null, '', '/security/recovery-codes?resume=AAAAAAAAAAAAAAAAAAAAAA');
    const post = vi.fn<ActionPost>(async () => DONE);
    await act(async () => {
      root.render(
        <I18nProvider locale="en">
          <ResumedAction csrf="check" post={post} navigate={vi.fn()}>
            <RecoveryCodesPage codes={CODES} csrf="check" />
          </ResumedAction>
        </I18nProvider>
      );
    });
    await settle();
    expect(shownCodes()).toEqual([...PREVIEW_RECOVERY_CODES.codes]);
    expect(container.querySelector('[data-resumed-action]')).toBeNull();
  });

  it('says the first set comes with a first passkey or app, for an account with neither', async () => {
    await renderPage({ remaining: 0, issuedAt: null, secondFactor: false });
    expect(container.textContent).toContain(en.t('account.recovery-codes.none'));
    expect(container.querySelector('[data-regenerate]')).toBeNull();
  });
});
