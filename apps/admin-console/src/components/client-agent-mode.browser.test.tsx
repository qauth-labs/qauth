import type { AdminSchemas } from '@qauth-labs/admin';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';

import { CLIENT, openClientPage } from '../testing/client-page';
import { press } from '../testing/review-page';

/**
 * AN AGENT CLIENT'S EMPTY MODE (#1811, ADR-007 §2), on the client's own page in Chromium: the auth
 * server permits such a client no `agent:*` scope, so the page never says that it sets no limit.
 */

vi.mock('../server/csrf', () => ({ csrfValue: vi.fn(), isCsrfValue: vi.fn() }));
vi.mock('../server/request-context', () => ({ currentRequest: vi.fn() }));
vi.mock('@tanstack/react-start', () => ({
  createServerOnlyFn: (load: unknown) => load,
}));
vi.mock('@tanstack/react-router', async (importOriginal) => {
  const { CONSOLE_VIEW } = await import('../testing/console-view');
  return {
    ...(await importOriginal<typeof import('@tanstack/react-router')>()),
    getRouteApi: () => ({ useLoaderData: () => CONSOLE_VIEW }),
  };
});

const en = translatorFor('en');

const NO_MODE = 'No agent mode';

const openAgent = (
  maxAgentMode: AdminSchemas.AdminClient['maxAgentMode'] = null
) =>
  openClientPage('access', {
    client: { ...CLIENT, isAgent: true, maxAgentMode },
  });

const modeSelect = () =>
  page.getByRole('combobox', {
    name: en.t('admin.clients.field.agent-mode'),
    exact: true,
  });
const modeRow = () => document.querySelector('[data-setting="maxAgentMode"]');

/** The admin API's preview of a mode taken away. */
const MODE_REMOVED: AdminSchemas.AdminChangePreview = {
  etag: '"client-1"',
  class: 'security',
  effects: [],
  permissions: ['clients.security'],
  scopes: ['qauth:admin:security'],
  approvalRequired: true,
  twoAdmin: 'recommended',
  eligibleApprovers: 1,
  endingAgentNodes: 2,
  changes: [
    {
      path: 'maxAgentMode',
      before: 'readonly',
      after: null,
      class: 'security',
      direction: 'tightening',
      effects: [],
      permissions: ['clients.security'],
      scopes: ['qauth:admin:security'],
      secret: false,
      environmentBound: false,
    },
  ],
};

describe('an agent client’s empty mode', () => {
  it('is no agent mode, which permits no agent scope', async () => {
    await openAgent();
    await expect.element(modeSelect()).toHaveDisplayValue(NO_MODE);
    expect(modeRow()?.textContent).toContain(
      "Empty permits no agent:* scope, and does not limit the client's other scopes."
    );
    // It is the default, so the row marks nothing.
    expect(modeRow()?.hasAttribute('data-not-default')).toBe(false);
  });

  it('is the default the page names beside a mode', async () => {
    await openAgent('readonly');
    await expect
      .element(modeSelect())
      .toHaveDisplayValue(en.t('admin.clients.agent-mode.readonly'));
    expect(modeRow()?.hasAttribute('data-not-default')).toBe(true);
    expect(modeRow()?.textContent).toContain(
      en.t('ui.setting-row.default', { defaultValue: NO_MODE })
    );
  });

  it('has the same name in the review before the save', async () => {
    const opened = await openAgent('readonly');
    await userEvent.selectOptions(modeSelect(), NO_MODE);
    await press(en.t('admin.clients.review'));
    await expect
      .poll(() => opened.posted.at(-1))
      .toMatchObject({
        action: 'preview',
        operation: 'clients.update',
        request: { body: { maxAgentMode: null } },
      });
    opened.answer({ kind: 'preview', preview: MODE_REMOVED });
    await expect
      .poll(() =>
        [...document.querySelectorAll('tr[data-path="maxAgentMode"] > td')].map(
          (cell) => cell.textContent
        )
      )
      .toEqual(['readonly', NO_MODE, expect.any(String)]);
    // How many running agents lose their access with it (#1725).
    await expect
      .element(
        page.getByText(
          en.t('ui.diff-before-save.ending-agent-nodes', { count: 2 })
        )
      )
      .toBeVisible();
  });
});
