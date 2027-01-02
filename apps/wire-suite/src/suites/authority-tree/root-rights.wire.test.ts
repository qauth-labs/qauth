import { describe, expect, it } from 'vitest';

import {
  AGENT_TASK_TYPE,
  askPerson,
  type Rights,
  rights,
  rootRequest,
} from '../../fixtures/authority-tree';
import { LEAD, WIDGETS } from '../../fixtures/authority-tree-clients';
import { newBrowser } from '../../fixtures/authorization';

/**
 * What an agent may ask a person for (ADR-014 "Phasing" P2, the root's bound at
 * the authorization endpoint): no more than its type is registered for, and
 * nothing the server does not know. The person never sees another request.
 */

/** Everything `lead` is registered for at one place. */
const ALLOWED = rights([WIDGETS], ['read', 'write']);

const REFUSED: readonly [string, Rights][] = [
  [
    'an action its type is not registered for',
    rights([WIDGETS], ['read', 'delete']),
  ],
  [
    'a place its type is not registered for',
    rights(['https://git.example.com/other/widgets'], ['read']),
  ],
  [
    'an unknown type',
    { ...ALLOWED, type: 'https://schemas.example.com/agent-task' },
  ],
  [
    'a caused_by, which the server alone writes',
    { ...ALLOWED, caused_by: '01890a5d-ac96-774b-bcce-b302099a8057' },
  ],
];

describe('[GET /oauth/authorize] RFC 9396 §5 — the authorization_details of a root', () => {
  it.each(REFUSED)(
    'sends a request with %s back with invalid_authorization_details, before anybody is asked to sign in (§5)',
    async (_what, refused) => {
      // An allowed object beside it does not carry it through.
      const request = rootRequest(LEAD, { details: [ALLOWED, refused] });

      const { params, pages, steps } = await askPerson(
        await newBrowser(),
        request
      );

      expect(params.get('error')).toBe('invalid_authorization_details');
      expect(params.get('state')).toBe(request.state);
      expect(params.has('code')).toBe(false);
      expect(pages).toEqual([]);
      expect(steps).toEqual([]);
    }
  );

  it('asks the person for what the type is registered for, and gives the code (§5)', async () => {
    const request = rootRequest(LEAD, { details: [ALLOWED] });

    const { params, pages, steps } = await askPerson(
      await newBrowser(),
      request
    );

    expect(params.get('error')).toBeNull();
    expect(params.get('code')).toBeTruthy();
    expect(pages).toEqual(['sign-in', 'consent']);
    // The person read the place and the actions before they allowed them.
    const shown = JSON.stringify(steps.at(-1)?.params);
    for (const right of [WIDGETS, 'read', 'write'])
      expect(shown).toContain(`"${right}"`);
    expect(shown).not.toContain(AGENT_TASK_TYPE);
  });
});
