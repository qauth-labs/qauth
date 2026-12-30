import type { AdminSchemas } from '@qauth-labs/admin';
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import { type ServiceAccountRoles, takesServiceRoles } from '../server/clients';
import { ServiceAccountRolesSection } from './client-service-roles';

/**
 * THE SERVICE-ACCOUNT ROLES of a client's Roles tab (#1511): which clients are
 * offered a role, and the review each change opens.
 */

// The components take values from the server's modules, whose import chain loads Node's crypto and
// async hooks, which a browser lacks. Nothing here signs or reads a request.
vi.mock('../server/csrf', () => ({ csrfValue: vi.fn(), isCsrfValue: vi.fn() }));
vi.mock('../server/request-context', () => ({ currentRequest: vi.fn() }));

const en = translatorFor('en');

const role = (id: string, name: string): AdminSchemas.AdminRealmRole => ({
  id,
  name,
  description: null,
  client_id: null,
  version: 1,
  createdAt: '2026-11-01T00:00:00.000Z',
  updatedAt: '2026-11-01T00:00:00.000Z',
});
const AUDITOR = role('f1000000-0000-4000-8000-0000000000a1', 'auditor');
const EXPORTER = role('f1000000-0000-4000-8000-0000000000a2', 'exporter');

const MACHINE = {
  id: 'c1000000-0000-4000-8000-0000000000a1',
  client_id: 'nightly',
  grantTypes: ['client_credentials'],
  metadataDocument: null,
} satisfies Partial<AdminSchemas.AdminClient>;

async function section(
  data: ServiceAccountRoles,
  client: Pick<
    AdminSchemas.AdminClient,
    'id' | 'client_id' | 'grantTypes' | 'metadataDocument'
  > = MACHINE as never
) {
  const onReview = vi.fn();
  const { container } = await render(
    <I18nProvider locale="en">
      <ServiceAccountRolesSection
        client={client}
        realmId="7d1e2f3a-4b5c-4d6e-8f70-81a2b3c4d5e6"
        data={data}
        security={{}}
        href={(path) => path}
        locked={false}
        onReview={onReview}
      />
    </I18nProvider>
  );
  const press = (name: string) =>
    userEvent.click(page.getByRole('button', { name }));
  return { container, onReview, press };
}

describe('the service-account roles of a client', () => {
  it('opens the review of an assignment and of a removal, naming the role and the state as it is', async () => {
    const { onReview, press } = await section({
      held: { kind: 'shown', roles: [AUDITOR] },
      offered: [AUDITOR, EXPORTER],
    });
    await press(en.t('admin.administration.review'));
    expect(onReview).toHaveBeenLastCalledWith(
      expect.objectContaining({
        change: expect.objectContaining({
          operation: 'clients.serviceAccountRoles.assign',
          request: {
            path: {
              realmId: '7d1e2f3a-4b5c-4d6e-8f70-81a2b3c4d5e6',
              clientId: MACHINE.id,
              roleId: EXPORTER.id,
            },
            headers: { 'if-match': '*' },
          },
          preview: expect.objectContaining({
            class: 'security',
            changes: [
              expect.objectContaining({
                before: ['auditor'],
                after: ['auditor', 'exporter'],
                direction: 'loosening',
              }),
            ],
          }),
        }),
      }),
      'service-role-assigned'
    );
    await press(en.t('admin.users.roles.remove-label', { role: 'auditor' }));
    expect(onReview).toHaveBeenLastCalledWith(
      expect.objectContaining({
        change: expect.objectContaining({
          operation: 'clients.serviceAccountRoles.remove',
        }),
      }),
      'service-role-removed'
    );
  });

  it('lets a role be taken from a client that lost the grant, and offers it none', async () => {
    const web = { ...MACHINE, grantTypes: ['authorization_code'] } as never;
    const { container, press, onReview } = await section(
      { held: { kind: 'shown', roles: [AUDITOR] }, offered: null },
      web
    );
    expect(container.textContent).toContain(
      en.t('admin.clients.service-roles.dormant')
    );
    expect(container.querySelector('select')).toBeNull();
    await press(en.t('admin.users.roles.remove-label', { role: 'auditor' }));
    expect(onReview).toHaveBeenCalledOnce();
  });

  it('says when the roles could not be read', async () => {
    const { container } = await section({
      held: { kind: 'refused' },
      offered: null,
    });
    expect(container.textContent).toContain(
      en.t('admin.clients.service-roles.refused')
    );
    const empty = await section({
      held: { kind: 'shown', roles: [] },
      offered: null,
    });
    expect(empty.container.textContent).toContain(
      en.t('admin.users.roles.unreadable')
    );
  });

  it('are given only with the client_credentials grant, and never to a document’s client', () => {
    expect(takesServiceRoles(MACHINE as never)).toBe(true);
    expect(
      takesServiceRoles({
        ...MACHINE,
        grantTypes: ['authorization_code'],
      } as never)
    ).toBe(false);
    expect(
      takesServiceRoles({
        ...MACHINE,
        metadataDocument: 'https://agent.example.com/c',
      } as never)
    ).toBe(false);
  });
});
