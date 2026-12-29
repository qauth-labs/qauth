import { join } from 'node:path';

import { strictValidator } from '@qauth-labs/shared-interaction-contract/src/testing/schema-validator';
import { loadVectors } from '@qauth-labs/shared-test-vectors';
import { describe, expect, it } from 'vitest';

import { REPO_ROOT } from '../testing/published-files';
import { FIPA_WIRE_PATH, fipaWireSchema } from './fipa-wire';
import { FIPA_STEP_NAMES, STEP_URNS } from './steps';

/**
 * The JSON Schema of the authorization challenge endpoint's wire (#717): the
 * published copy is what the grammar gives, and it describes what the
 * endpoint's mapper answers and what the shared first-party vectors send.
 */

type Json = Record<string, unknown>;

const ajv = strictValidator();
const schema = fipaWireSchema();
ajv.addSchema(schema);
const definition = (name: string) => {
  const validate = ajv.getSchema(`${String(schema['$id'])}#/$defs/${name}`);
  if (validate === undefined)
    throw new Error(`the wire schema defines no ${name}`);
  return (value: unknown) => ({
    valid: validate(value) === true,
    errors: validate.errors,
  });
};
const request = definition('request');
const response = definition('response');

const steps = loadVectors<
  { step: { type: string; answer: Json } },
  { fipa: { status: number; body: Json } }
>('interaction/steps');
const requests = loadVectors<
  Json,
  { params?: Json; assertion?: { claims: Json } }
>('first-party/challenge-request');
const responses = loadVectors<
  { body: unknown },
  { outcome?: string; error?: string }
>('first-party/challenge-response');

const AUTHENTICATION = {
  client_assertion_type:
    'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
  client_assertion: 'header.payload.signature',
};

describe('the published wire schema', () => {
  it('is what the grammar gives (`pnpm nx test server-step-grammar -- -u` rewrites it)', async () => {
    await expect(`${JSON.stringify(schema, null, 2)}\n`).toMatchFileSnapshot(
      join(REPO_ROOT, FIPA_WIRE_PATH)
    );
  });
});

describe('it describes the answers', () => {
  it.each(
    steps.cases.map((vector) => [vector.id, vector.expected.fipa.body] as const)
  )('the mapper’s, for the step example %s', (_id, body) => {
    const { valid, errors } = response(body);
    expect(errors).toBeNull();
    expect(valid).toBe(true);
    expect(response({ ...body, error_description: 'x' }).valid).toBe(false);
  });

  it.each(responses.cases.map((vector) => [vector.id, vector] as const))(
    'the shared vector %s, unless the vector is of an answer the endpoint never gives',
    (_id, { input, expected }) => {
      const wrong = ['iss_mismatch', 'invalid_response'].includes(
        expected.error ?? ''
      );
      const foreign =
        expected.outcome === 'unavailable' &&
        (input.body as Json)['iss'] === undefined;
      // A wrong issuer is a well-formed answer of another server.
      if (expected.error === 'iss_mismatch') return;
      expect(response(input.body).valid).toBe(!wrong && !foreign);
    }
  );

  it('and no error of another step', () => {
    const body = structuredClone(
      steps.cases.find(({ id }) => id === 'password')?.expected.fipa.body
    ) as Json;
    expect(
      response({ ...body, qauth_interaction_error: 'invalid_credentials' })
        .valid
    ).toBe(true);
    expect(
      response({ ...body, qauth_interaction_error: 'code_expired' }).valid
    ).toBe(false);
  });
});

describe('it describes the requests', () => {
  const answered = steps.cases.filter(({ input }) =>
    FIPA_STEP_NAMES.some((name) => STEP_URNS[name] === input.step.type)
  );

  it.each(answered.map(({ id, input }) => [id, input.step] as const))(
    'the later round that answers the step example %s, and one with a parameter of round 0 not',
    (_id, step) => {
      const later = {
        ...AUTHENTICATION,
        auth_session: 'x'.repeat(43),
        qauth_interaction_type: step.type,
        ...step.answer,
      };
      const { valid, errors } = request(later);
      expect(errors).toBeNull();
      expect(valid).toBe(true);
      expect(request({ ...later, scope: 'openid' }).valid).toBe(false);
      expect(request({ ...later, auth_session: undefined }).valid).toBe(false);
    }
  );

  // A case that sends nothing has an `error` instead.
  const sent = requests.cases.flatMap(
    ({ id, expected: { params, assertion } }) =>
      params === undefined || assertion === undefined
        ? []
        : [{ id, params, claims: assertion.claims }]
  );

  it.each(sent)(
    'the shared vector $id, and the claims of its assertion',
    ({ params, claims }) => {
      const { valid, errors } = request({ ...AUTHENTICATION, ...params });
      expect(errors).toBeNull();
      expect(valid).toBe(true);
      expect(definition('clientAssertion')(claims).valid).toBe(true);
      const unnamed = Object.fromEntries(
        Object.entries(claims).filter(([name]) => name !== 'qauth_end_user_ip')
      );
      expect(definition('clientAssertion')(unnamed).valid).toBe(false);
    }
  );
});
