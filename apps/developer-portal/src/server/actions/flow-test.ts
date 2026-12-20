import { createServerFn } from '@tanstack/react-start';

import { FLOW_TEST_SCOPES_MAX, FLOW_TEST_SECRET_MAX, SCOPE_TOKEN } from '../flow-test';
import {
  discardFlowTestHandler,
  exchangeFlowTestHandler,
  flowTestConsoleHandler,
  type FlowTestConsoleView,
  type FlowTestPickerClient,
  type FlowTestSelectedClient,
  startFlowTestHandler,
} from './flow-test.server';

export type { FlowTestConsoleView, FlowTestPickerClient, FlowTestSelectedClient };
export type {
  FlowTestExchangeAnswer,
  FlowTestRealm,
  FlowTestRunView,
  FlowTestStartAnswer,
} from '../flow-test';

/** A UUID: the developer API's id of a client. */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const record = (data: unknown): Record<string, unknown> =>
  typeof data === 'object' && data !== null ? (data as Record<string, unknown>) : {};

/** The flow test console's page (#715): the realm, the developer's clients and the session's run. */
export const flowTestConsoleFn = createServerFn({ method: 'GET' })
  .validator((data: unknown): { client?: string | undefined } => {
    const client = record(data)['client'];
    return { client: typeof client === 'string' && UUID.test(client) ? client : undefined };
  })
  .handler(flowTestConsoleHandler);

/**
 * Start a run of one of the developer's clients with the scopes picked. A
 * POST: the server checks the client and the realm, keeps `state` and the
 * code verifier, and answers the authorization request to send the browser
 * to. The validator's errors name no value.
 */
export const startFlowTestFn = createServerFn({ method: 'POST' })
  .validator((data: unknown): { clientId: string; scopes: string[] } => {
    const input = record(data);
    const clientId = input['clientId'];
    const scopes = input['scopes'];
    if (typeof clientId !== 'string' || !UUID.test(clientId)) {
      throw new Error('Invalid input: expected a client id');
    }
    if (
      !Array.isArray(scopes) ||
      scopes.length > FLOW_TEST_SCOPES_MAX ||
      !scopes.every((scope) => typeof scope === 'string' && SCOPE_TOKEN.test(scope))
    ) {
      throw new Error('Invalid input: expected a list of scopes');
    }
    return { clientId, scopes: [...new Set(scopes as string[])] };
  })
  .handler(startFlowTestHandler);

/**
 * Exchange the run's code at the realm's token endpoint. A POST: the client
 * secret pasted for this run rides in the request's body, is used once and
 * kept nowhere. The validator's error never names it.
 */
export const exchangeFlowTestFn = createServerFn({ method: 'POST' })
  .validator((data: unknown): { secret?: string | undefined } => {
    const secret = record(data)['secret'];
    if (secret === undefined || secret === null || secret === '') return {};
    if (typeof secret !== 'string' || secret.length > FLOW_TEST_SECRET_MAX) {
      throw new Error('Invalid input: expected a client secret');
    }
    return { secret };
  })
  .handler(exchangeFlowTestHandler);

/** Drop the session's run, to start over. */
export const discardFlowTestFn = createServerFn({ method: 'POST' }).handler(discardFlowTestHandler);
