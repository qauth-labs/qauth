import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { ClientChoices } from '../server/scopes';
import { useResourceServerPreview } from './resource-servers';
import { ClientPicker, useNewScopeFields } from './scopes';

/**
 * THE CLIENT PICKER of a scope and of a resource server: what it says of a client whose
 * name no operator chose, in the list, among the picked and in the review.
 */

// The components take values from the server's modules, whose import chain loads Node's crypto and
// async hooks, which a browser lacks. Nothing here signs or reads a request.
vi.mock('../server/csrf', () => ({ csrfValue: vi.fn(), isCsrfValue: vi.fn() }));
vi.mock('../server/request-context', () => ({ currentRequest: vi.fn() }));

const en = translatorFor('en');

const CHOICES: ClientChoices = {
  clients: [
    { clientId: 'billing-portal', name: 'Billing portal', origin: 'operator' },
    { clientId: 'b7c1e0', name: 'Billing portal', origin: 'self' },
  ],
  more: false,
};

const NOTE = en.t('admin.scopes.picker.unverified', { origin: 'self' });

function Picker() {
  const [picked, setPicked] = useState<readonly string[]>([]);
  const fields = useNewScopeFields(CHOICES);
  const preview = useResourceServerPreview(CHOICES);
  const reviewed = fields({
    scope: 'a:b',
    texts: [],
    sensitive: false,
    anyClient: false,
    clients: picked,
  });
  const changed = preview({
    class: 'security',
    approvalRequired: true,
    twoAdmin: false,
    eligibleApprovers: 1,
    changes: [
      {
        path: 'clients',
        class: 'security',
        direction: 'loosening',
        before: [],
        after: picked,
      },
    ],
  } as never);
  return (
    <>
      <ClientPicker choices={CHOICES} picked={picked} onChange={setPicked} />
      <output aria-label="scope review">
        {JSON.stringify(
          reviewed.find((field) => field.path === 'clients')?.after
        )}
      </output>
      <output aria-label="server review">
        {JSON.stringify(changed.changes[0]?.after)}
      </output>
    </>
  );
}

const Harness = () => (
  <I18nProvider locale="en">
    <Picker />
  </I18nProvider>
);

describe('the client picker', () => {
  it('marks a client that registered itself, whatever its name, up to the review', async () => {
    await render(<Harness />);
    const found = page.getByRole('list', {
      name: en.t('admin.scopes.picker.found'),
    });
    const rows = found.getByRole('listitem');
    await expect.element(rows.nth(1).getByText(NOTE)).toBeVisible();
    await expect.element(rows.nth(0).getByText(NOTE)).not.toBeInTheDocument();

    for (const client of ['billing-portal', 'b7c1e0']) {
      await userEvent.click(
        page.getByRole('button', {
          name: en.t('admin.scopes.picker.add-label', { client }),
        })
      );
    }

    const picked = page.getByRole('list', {
      name: en.t('admin.scopes.picker.picked'),
    });
    await expect.element(picked.getByText(NOTE)).toBeVisible();
    const review = JSON.stringify([
      'billing-portal',
      en.t('admin.scopes.client-unverified', {
        client: 'b7c1e0',
        origin: 'self',
      }),
    ]);
    await expect
      .element(page.getByLabelText('scope review'))
      .toHaveTextContent(review);
    await expect
      .element(page.getByLabelText('server review'))
      .toHaveTextContent(review);
  });
});
