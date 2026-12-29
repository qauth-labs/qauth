import { createFileRoute } from '@tanstack/react-router';

/**
 * `GET /flow-test/callback` (#715): where the realm sends the browser back
 * from a flow test console run's authorization request. The answer's
 * `state` and `iss` are checked on the server and its code kept in the run;
 * the browser is sent on to `/flow-test` with nothing in its address.
 * Server-only.
 */
export const Route = createFileRoute('/flow-test/callback')({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const { answerFlowTestCallback } =
          await import('../../server/actions/flow-test.server');
        return answerFlowTestCallback(request);
      },
    },
  },
});
