import { describe, expect, it } from 'vitest';

import type { LiveAdminGrant } from '../../helpers/admin-grant-rules';
import { PERMISSION_REGISTRY } from '../../helpers/admin-permissions';
import { readableRealms } from './readable-realms';

/**
 * Which realms the realm list shows an operator-realm admin (#694): those its
 * grants let it read, as the authority stage would admit it to each.
 */

const OPERATOR = {
  id: '00000000-0000-4000-8000-00000000000a',
  isOperator: true,
};
const TENANT = '00000000-0000-4000-8000-00000000000b';
const OTHER = '00000000-0000-4000-8000-00000000000c';
const READ = 'qauth:admin:read';

function grant(
  target: string | null,
  role: { builtIn: string } | { permissionIds: string[]; disabled?: boolean }
): LiveAdminGrant {
  const custom = 'permissionIds' in role;
  return {
    grant: {
      id: `grant-${target ?? 'every'}`,
      userId: 'operator-admin',
      builtInRole: custom ? null : role.builtIn,
      roleId: custom ? 'role-1' : null,
      targetRealmId: target,
    },
    role: custom
      ? {
          id: 'role-1',
          realmId: OPERATOR.id,
          permissionIds: role.permissionIds,
          disabledAt: role.disabled === true ? 1 : null,
        }
      : null,
    account: { realmId: OPERATOR.id },
  } as unknown as LiveAdminGrant;
}

const readable = (live: LiveAdminGrant[], scopes: string = READ) =>
  readableRealms(live, OPERATOR, scopes, PERMISSION_REGISTRY);

describe('readableRealms (#694)', () => {
  it('reads every realm through a grant on every realm that gives realms.read', () => {
    expect(
      readable([
        grant(OPERATOR.id, { builtIn: 'viewer' }),
        grant(null, { builtIn: 'viewer' }),
      ])
    ).toBe('every');
  });

  it('reads only the realms its grants name otherwise', () => {
    expect(
      readable([
        grant(OPERATOR.id, { builtIn: 'viewer' }),
        grant(TENANT, { builtIn: 'editor' }),
      ])
    ).toEqual([OPERATOR.id, TENANT]);
  });

  it('reads no realm through a grant that does not give realms.read', () => {
    expect(
      readable([
        grant(OPERATOR.id, { builtIn: 'viewer' }),
        // A role without realms.read, on every realm and on one.
        grant(null, { builtIn: 'account-closer' }),
        grant(TENANT, { permissionIds: [] }),
        // A disabled role gives nothing.
        grant(OTHER, { permissionIds: ['realms.read'], disabled: true }),
      ])
    ).toEqual([OPERATOR.id]);
  });

  it('reads nothing when the token carries no admin scope', () => {
    expect(readable([grant(null, { builtIn: 'viewer' })], 'openid')).toEqual(
      []
    );
  });
});
