import { describe, expect, it } from 'vitest';

import {
  type Approval,
  approve,
  askPerson,
  grantedToken,
  requestToken,
  rights,
  type RootRequest,
  rootRequest,
} from '../../fixtures/authority-tree';
import {
  GEARS,
  LEAD,
  NOTES,
  NOTES_APP,
  REVIEWER,
  SOLO,
  TASKS,
  WIDGETS,
} from '../../fixtures/authority-tree-clients';
import { newBrowser } from '../../fixtures/authorization';
import { STEPS } from '../../helpers/interaction';
import { newSigningKey } from '../../helpers/signing-key';

/**
 * What a person reads before they allow a root, and that no agent gets one without it
 * (ADR-014 §11, ADR-015 Decision 11): the step holds the whole of what the tree may
 * have, and the token holds that and no more.
 */

const PURPOSE = 'Bring the open issues of the two repositories up to date';

/** The parameters of the consent step that the person was shown. */
function consentStep({ steps }: Approval): Record<string, unknown> {
  const params = steps.find(({ step }) => step === STEPS.consent)?.params[
    STEPS.consent
  ];
  if (params === undefined) throw new Error('the person saw no consent step');
  return params;
}

describe('[GET /oauth/authorize] [POST /oauth/token] RFC 9396 §7 — what the consent step of a root says, and what its token holds', () => {
  const DETAILS = [
    { ...rights([WIDGETS], ['read', 'write']), purpose: PURPOSE },
    { ...rights([GEARS], ['read']), purpose: PURPOSE },
  ];

  it.each<
    [string, RootRequest, { resources: string[]; audience: readonly string[] }]
  >([
    [
      'names one resource',
      { resource: NOTES },
      { resources: [NOTES], audience: [LEAD.id, REVIEWER.id] },
    ],
    [
      'names none, and so is for all its client is registered for',
      {},
      {
        resources: [],
        audience: [LEAD.id, REVIEWER.id, SOLO.id, NOTES, TASKS],
      },
    ],
  ])(
    'are the same scopes, agent types, places, actions, audience and purpose, for a request that %s (§3.1, §7, §9.1)',
    async (_what, asks, where) => {
      const key = await newSigningKey();

      const approval = await approve(
        LEAD,
        { ...asks, details: DETAILS },
        await newBrowser()
      );
      const { tokens, claims } = await grantedToken(
        LEAD,
        key,
        await requestToken(LEAD, approval.form, { key })
      );

      const step = consentStep(approval);
      const scopes = step['scopes'] as readonly { readonly scope: string }[];
      const asked = LEAD.scope.split(' ').sort();
      expect(scopes.map(({ scope }) => scope).sort()).toEqual(asked);
      expect(tokens.scope?.split(' ').sort()).toEqual(asked);
      const { tree } = step['agent'] as { tree: Record<string, unknown> };
      expect(tree['purpose']).toBe(PURPOSE);
      expect(tree['rights']).toEqual([
        { adapters: ['git'], locations: [WIDGETS], actions: ['read', 'write'] },
        { adapters: ['git'], locations: [GEARS], actions: ['read'] },
      ]);
      // The agent types it may start, its own among them.
      expect(tree['agents']).toEqual([
        { client_id: LEAD.id, name: 'Wire suite lead' },
        { client_id: REVIEWER.id, name: 'Wire suite reviewer' },
      ]);
      const audience = step['audience'] as readonly string[];
      expect(step['resources']).toEqual(where.resources);
      expect([...audience].sort()).toEqual([...where.audience].sort());

      expect(tokens['authorization_details']).toEqual(DETAILS);
      expect(claims['authorization_details']).toEqual(DETAILS);
      expect([claims.aud].flat().sort()).toEqual(
        [...where.resources, ...where.audience].sort()
      );
    }
  );
});

describe('[GET /oauth/authorize] OIDC Core 1.0 §3.1.2.6 — prompt=none from an agent type', () => {
  it('is consent_required, though the person is signed in and has allowed the same before (§3.1.2.1, §3.1.2.6)', async () => {
    const person = await newBrowser();
    const scope = 'openid read:notes';
    const silently = async (client: typeof LEAD) => {
      // The person allows it, and has it remembered.
      await approve(client, { scope }, person);
      const request = rootRequest(client, { scope, prompt: 'none' });
      return { request, ...(await askPerson(person, request)) };
    };

    const agent = await silently(LEAD);

    expect(agent.params.get('error')).toBe('consent_required');
    expect(agent.params.get('state')).toBe(agent.request.state);
    expect(agent.params.has('code')).toBe(false);
    expect(agent.pages).toEqual([]);

    // The same of a client that is no agent is answered from the consent it has.
    const ordinary = await silently(NOTES_APP);
    expect(ordinary.params.get('code')).toBeTruthy();
    expect(ordinary.pages).toEqual([]);
  });
});
