// @vitest-environment jsdom
import type { AdminSchemas } from '@qauth-labs/admin';
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { type ServiceAccountRoles, takesServiceRoles } from '../server/clients';
import { ServiceAccountRolesSection } from './client-service-roles';

/**
 * THE SERVICE-ACCOUNT ROLES of a client's Roles tab (#1511): which clients are
 * offered a role, and the review each change opens.
 */

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

afterEach(() => {
  document.body.innerHTML = '';
});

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

function section(
  data: ServiceAccountRoles,
  client: Pick<
    AdminSchemas.AdminClient,
    'id' | 'client_id' | 'grantTypes' | 'metadataDocument'
  > = MACHINE as never
) {
  const onReview = vi.fn();
  const container = document.createElement('div');
  document.body.append(container);
  act(() => {
    createRoot(container).render(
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
  });
  const press = (name: string) => {
    const button = [...container.querySelectorAll('button')].find(
      (candidate) => (candidate.getAttribute('aria-label') ?? candidate.textContent) === name
    );
    if (button === undefined) throw new Error(`no button ${name}`);
    act(() => button.click());
  };
  return { container, onReview, press };
}

describe('the service-account roles of a client', () => {
  it('opens the review of an assignment and of a removal, naming the role and the state as it is', () => {
    const { onReview, press } = section({
      held: { kind: 'shown', roles: [AUDITOR] },
      offered: [AUDITOR, EXPORTER],
    });
    press(en.t('admin.administration.review'));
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
    press(en.t('admin.users.roles.remove-label', { role: 'auditor' }));
    expect(onReview).toHaveBeenLastCalledWith(
      expect.objectContaining({
        change: expect.objectContaining({ operation: 'clients.serviceAccountRoles.remove' }),
      }),
      'service-role-removed'
    );
  });

  it('lets a role be taken from a client that lost the grant, and offers it none', () => {
    const web = { ...MACHINE, grantTypes: ['authorization_code'] } as never;
    const { container, press, onReview } = section(
      { held: { kind: 'shown', roles: [AUDITOR] }, offered: null },
      web
    );
    expect(container.textContent).toContain(en.t('admin.clients.service-roles.dormant'));
    expect(container.querySelector('select')).toBeNull();
    press(en.t('admin.users.roles.remove-label', { role: 'auditor' }));
    expect(onReview).toHaveBeenCalledOnce();
  });

  it('says when the roles could not be read', () => {
    const { container } = section({ held: { kind: 'refused' }, offered: null });
    expect(container.textContent).toContain(en.t('admin.clients.service-roles.refused'));
    expect(
      section({ held: { kind: 'shown', roles: [] }, offered: null }).container.textContent
    ).toContain(en.t('admin.users.roles.unreadable'));
  });

  it('are given only with the client_credentials grant, and never to a document’s client', () => {
    expect(takesServiceRoles(MACHINE as never)).toBe(true);
    expect(takesServiceRoles({ ...MACHINE, grantTypes: ['authorization_code'] } as never)).toBe(
      false
    );
    expect(
      takesServiceRoles({ ...MACHINE, metadataDocument: 'https://agent.example.com/c' } as never)
    ).toBe(false);
  });
});
