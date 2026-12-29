import { describe, expect, it } from 'vitest';

import { applyTokenMappers, type MapperSubject } from './apply';
import { RESERVED_CLAIMS } from './reserved-claims';
import {
  checkTokenMapper,
  MAX_CONSTANT_VALUE_LENGTH,
  type TokenMapperCheck,
  type TokenMapperProblemCode,
} from './token-mappers';

const RESOURCE = 'https://api.example.com/orders';
const CONTEXT = { registeredResources: new Set([RESOURCE]) };
const NO_ONE: MapperSubject = {
  attribute: () => 'value',
  realmRoles: () => ['admin'],
  clientRoles: () => ['editor'],
  groups: () => ['staff'],
};

/** A valid mapper of each type that writes a claim, at `claim`. */
function claimMappers(
  claim: readonly string[]
): Record<string, Record<string, unknown>> {
  return {
    attribute: {
      type: 'attribute',
      claim,
      tokens: ['access_token'],
      attribute: 'department',
    },
    role: { type: 'role', claim, tokens: ['access_token'] },
    group: { type: 'group', claim, tokens: ['id_token'] },
    constant: { type: 'constant', claim, tokens: ['userinfo'], value: 'x' },
  };
}

function codes(check: TokenMapperCheck): TokenMapperProblemCode[] {
  return check.ok ? [] : check.problems.map((problem) => problem.code);
}

describe('checkTokenMapper (#703)', () => {
  it('takes a valid mapper of each type, in its canonical form', () => {
    for (const [type, mapper] of Object.entries(claimMappers(['department']))) {
      const check = checkTokenMapper(mapper, CONTEXT);
      expect(check.ok, type).toBe(true);
    }
    expect(
      checkTokenMapper({ type: 'audience', resource: RESOURCE }, CONTEXT)
    ).toEqual({
      ok: true,
      mapper: { type: 'audience', resource: RESOURCE },
    });
    expect(
      checkTokenMapper(
        {
          tokens: ['userinfo', 'access_token'],
          claim: ['dept'],
          type: 'attribute',
          transform: 'lowercase',
          attribute: 'department',
        },
        CONTEXT
      )
    ).toEqual({
      ok: true,
      mapper: {
        type: 'attribute',
        claim: ['dept'],
        tokens: ['access_token', 'userinfo'],
        attribute: 'department',
        transform: 'lowercase',
      },
    });
  });

  describe('refuses every reserved claim name at save and at apply, for every mapper type', () => {
    for (const reserved of RESERVED_CLAIMS) {
      for (const spelling of [reserved, reserved.toUpperCase()]) {
        it(`refuses ${spelling}`, () => {
          for (const [type, mapper] of Object.entries(
            claimMappers([spelling, 'nested'])
          )) {
            // At save.
            const check = checkTokenMapper(mapper, CONTEXT);
            expect(codes(check), type).toContain('reserved_claim');
            // At apply: a stored mapper that names it adds nothing.
            const output = applyTokenMappers(
              [{ id: type, definition: mapper }],
              NO_ONE,
              CONTEXT
            );
            expect(output.claims, type).toEqual({
              access_token: {},
              id_token: {},
              userinfo: {},
            });
            expect(output.skipped, type).toEqual([
              { id: type, reason: 'reserved_claim' },
            ]);
          }
          // The audience mapper names no claim: a claim member is refused at
          // save, and a stored one that carries it adds nothing at apply.
          const audience = {
            type: 'audience',
            resource: RESOURCE,
            claim: [spelling],
          };
          expect(codes(checkTokenMapper(audience, CONTEXT))).toContain(
            'unknown_member'
          );
          const output = applyTokenMappers(
            [{ id: 'audience', definition: audience }],
            NO_ONE,
            CONTEXT
          );
          expect(output.audiences).toEqual([]);
          expect(output.claims).toEqual({
            access_token: {},
            id_token: {},
            userinfo: {},
          });
        });
      }
    }
  });

  it('refuses an audience mapper for a resource the realm has not registered, at save and at apply', () => {
    const mapper = {
      type: 'audience',
      resource: 'https://unregistered.example.com/',
    };
    expect(codes(checkTokenMapper(mapper, CONTEXT))).toEqual([
      'unregistered_resource',
    ]);
    const output = applyTokenMappers(
      [{ id: 'm', definition: mapper }],
      NO_ONE,
      CONTEXT
    );
    expect(output.audiences).toEqual([]);
    expect(output.skipped).toEqual([
      { id: 'm', reason: 'unregistered_resource' },
    ]);
    // Registered when saved, gone when applied: nothing is added.
    expect(
      checkTokenMapper({ type: 'audience', resource: RESOURCE }, CONTEXT).ok
    ).toBe(true);
    expect(
      applyTokenMappers(
        [{ id: 'm', definition: { type: 'audience', resource: RESOURCE } }],
        NO_ONE,
        { registeredResources: new Set() }
      ).audiences
    ).toEqual([]);
  });

  it("refuses a QAuth API's audience, even when the registry holds it", () => {
    const resource = 'urn:qauth:aud:admin';
    expect(
      codes(
        checkTokenMapper(
          { type: 'audience', resource },
          { registeredResources: new Set([resource]) }
        )
      )
    ).toEqual(['reserved_audience']);
  });

  it('refuses a resource that is no absolute URI or has a fragment', () => {
    for (const resource of [
      'orders',
      'https://api.example.com/#x',
      '',
      'https://a b.example.com/',
      42,
    ]) {
      expect(
        codes(checkTokenMapper({ type: 'audience', resource }, CONTEXT)),
        String(resource)
      ).toEqual(['invalid_resource']);
    }
  });

  it('refuses an attribute the server reads itself, or one that is no field name', () => {
    const mapper = claimMappers(['contact'])['attribute'] as Record<
      string,
      unknown
    >;
    expect(
      codes(checkTokenMapper({ ...mapper, attribute: 'email' }, CONTEXT))
    ).toEqual(['reserved_attribute']);
    expect(
      codes(checkTokenMapper({ ...mapper, attribute: 'Department' }, CONTEXT))
    ).toEqual(['invalid_attribute']);
    expect(
      codes(checkTokenMapper({ ...mapper, transform: 'eval' }, CONTEXT))
    ).toEqual(['invalid_transform']);
  });

  it('refuses a mapper that is no document of a known type: no script mappers', () => {
    expect(codes(checkTokenMapper(null, CONTEXT))).toEqual(['not_a_mapper']);
    expect(codes(checkTokenMapper([], CONTEXT))).toEqual(['not_a_mapper']);
    expect(codes(checkTokenMapper({}, CONTEXT))).toEqual(['missing']);
    expect(
      codes(
        checkTokenMapper(
          {
            type: 'script',
            claim: ['x'],
            tokens: ['access_token'],
            script: 'return 1',
          },
          CONTEXT
        )
      )
    ).toEqual(['unknown_type']);
    expect(
      codes(
        checkTokenMapper(
          {
            type: 'constant',
            claim: ['x'],
            tokens: ['access_token'],
            value: 'x',
            script: 'y',
          },
          CONTEXT
        )
      )
    ).toEqual(['unknown_member']);
  });

  it('refuses missing members, a bad claim path and bad tokens', () => {
    expect(codes(checkTokenMapper({ type: 'group' }, CONTEXT))).toEqual([
      'missing',
      'missing',
    ]);
    for (const claim of [
      [],
      'roles',
      ['a b'],
      ['__proto__'],
      ['a', 'b', 'c', 'd', 'e'],
    ]) {
      expect(
        codes(
          checkTokenMapper(
            { type: 'group', claim, tokens: ['id_token'] },
            CONTEXT
          )
        ),
        JSON.stringify(claim)
      ).toEqual(['invalid_claim']);
    }
    for (const tokens of [
      [],
      ['access_token', 'access_token'],
      ['logout_token'],
      'id_token',
    ]) {
      expect(
        codes(
          checkTokenMapper({ type: 'group', claim: ['g'], tokens }, CONTEXT)
        ),
        JSON.stringify(tokens)
      ).toEqual(['invalid_tokens']);
    }
  });

  it('refuses a role mapper whose client is no client_id', () => {
    for (const client of ['', 'a b', 7]) {
      expect(
        codes(
          checkTokenMapper(
            { type: 'role', claim: ['r'], tokens: ['id_token'], client },
            CONTEXT
          )
        ),
        String(client)
      ).toEqual(['invalid_client']);
    }
  });

  it('takes a JSON constant within its limits, and refuses one beyond them', () => {
    const constant = (value: unknown) =>
      checkTokenMapper(
        { type: 'constant', claim: ['c'], tokens: ['id_token'], value },
        CONTEXT
      );
    for (const value of [
      'x',
      0,
      -1.5,
      true,
      ['a', 1, false],
      { tier: 'gold', limits: { daily: 10 } },
    ]) {
      expect(constant(value).ok, JSON.stringify(value)).toBe(true);
    }
    for (const value of [
      null,
      Number.NaN,
      Number.POSITIVE_INFINITY,
      [null],
      { 'a b': 1 },
      JSON.parse('{"__proto__": {"polluted": true}}'),
      [[[[['too deep']]]]],
      'x'.repeat(MAX_CONSTANT_VALUE_LENGTH),
    ]) {
      expect(codes(constant(value)), JSON.stringify(value)).toEqual([
        'invalid_value',
      ]);
    }
  });

  it('copies a constant value, so the stored document is never shared', () => {
    const value = { tier: ['gold'] };
    const check = checkTokenMapper(
      { type: 'constant', claim: ['c'], tokens: ['id_token'], value },
      CONTEXT
    );
    if (!check.ok || check.mapper.type !== 'constant')
      throw new Error('refused');
    expect(check.mapper.value).toEqual(value);
    expect(check.mapper.value).not.toBe(value);
  });
});
