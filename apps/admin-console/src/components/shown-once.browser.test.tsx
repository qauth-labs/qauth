import type { AdminSchemas } from '@qauth-labs/admin';
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { type ReactNode, useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { page } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import { AddedAdmin } from './added-admin';
import { ApplyOutcome } from './realm-file';

/**
 * WHAT A PAGE SHOWS ONCE and loses when it is left, so a page the browser keeps for Back holds
 * none: a new admin's enrolment link, and the client secrets a realm-file import made.
 */

// The components take values from the server's modules, whose import chain loads Node's crypto and
// async hooks, which a browser lacks. Nothing here signs or reads a request.
vi.mock('../server/csrf', () => ({ csrfValue: vi.fn(), isCsrfValue: vi.fn() }));
vi.mock('../server/request-context', () => ({ currentRequest: vi.fn() }));

const en = translatorFor('en');

const mount = (node: ReactNode) =>
  render(<I18nProvider locale="en">{node}</I18nProvider>);

function Added({ url }: { readonly url: string }) {
  const [enrolment, setEnrolment] = useState<
    AdminSchemas.AdminAccountCreated['enrolment'] | null
  >({
    url,
    expiresAt: '2026-12-01T09:00:00.000Z',
  });
  return (
    <AddedAdmin
      admin={{ id: 'a7000000-0000-4000-8000-0000000000b1', approvesFrom: null }}
      enrolment={enrolment}
      onForget={() => setEnrolment(null)}
    />
  );
}

describe('a value the page shows once', () => {
  it('is gone from the added admin’s outcome before the browser keeps the page', async () => {
    const url =
      'https://operator.example/ui/admin-enrolment#token=one-time-value';
    await mount(<Added url={url} />);
    await expect
      .element(
        page.getByRole('group', { name: en.t('admin.admins.enrolment-link') })
      )
      .toBeVisible();

    // Read at once: nothing of the page runs after the event.
    window.dispatchEvent(new Event('pagehide'));

    expect(document.documentElement.outerHTML).not.toContain('one-time-value');
    await expect
      .element(page.getByText(en.t('admin.admins.enrolment-gone')))
      .toBeVisible();
  });

  it('is gone from the import’s outcome before the browser keeps the page', async () => {
    const data = {
      createdClientSecrets: [
        { client_id: 'new-app', clientSecret: 'made-by-import' },
      ],
    };
    await mount(
      <ApplyOutcome
        result={{ kind: 'done', status: 200, data } as never}
        planChanged={false}
        onPlanAgain={vi.fn()}
      />
    );
    await expect
      .element(
        page.getByRole('group', {
          name: en.t('admin.realm-file.apply.secret-label', {
            client: 'new-app',
          }),
        })
      )
      .toBeVisible();

    window.dispatchEvent(new Event('pagehide'));

    expect(document.documentElement.outerHTML).not.toContain('made-by-import');
    await expect
      .element(page.getByText(en.t('admin.realm-file.apply.secrets-gone')))
      .toBeVisible();
  });
});
