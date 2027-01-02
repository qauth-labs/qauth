import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

/**
 * ACCOUNT OPERATIONS THAT ASK FOR A PASSKEY APPROVAL, for the tests (#1665): one
 * renames one of the person's agents. Its body may carry a `key`, which it
 * declares secret, as an upload of a key would. The other does the same under
 * another id, so that an approval of one is tried on the other.
 *
 * They are registered as a route of the product is, in the account API's own scope
 * (`AppOptions.accountFixtureRoutes`, or a suite's own server). The app's modules are
 * imported when the routes are made, since a boot of the harness sets the environment
 * they read and resets the module registry first.
 */

/** The operation's id. */
export const APPROVED_RENAME = 'account.fixtureAgents.rename';

/** The id of the operation beside it, which takes the same parameters and body. */
export const APPROVED_RELABEL = 'account.fixtureAgents.relabel';

/** The path of each under the account API's prefix, for the agent `id`. */
export const approvedRenamePath = (id: string): string =>
  `/fixture-agents/${id}/name`;
export const approvedRelabelPath = (id: string): string =>
  `/fixture-agents/${id}/label`;

/** What the suite sees of the operation, and may have it do. */
export interface ApprovedRenameRuns {
  /** The name each run wrote, a run that was rolled back included. */
  readonly names: string[];
  /** Fail after the write, so that its transaction is rolled back. */
  fails: boolean;
}

interface AgentRow {
  readonly version: number;
  readonly handle: string;
  readonly displayName: string;
}

/** The routes of both operations, for the account API's scope. */
export async function approvedRenameRoutes(
  runs: ApprovedRenameRuns
): Promise<(scope: FastifyInstance) => void> {
  const { runApproved } = await import('../app/account-approvals/gate');
  const { defineAccountApproval } =
    await import('../app/account-approvals/operations');
  const { familyTokenSecurity } =
    await import('../app/api-conventions/family-documents');
  const { accountOperation } =
    await import('../app/helpers/account-operation-guard');
  const { ACCOUNT_ROUTE_CONFIG } =
    await import('../app/helpers/account-request-counts');
  const { requestRealm } = await import('../app/helpers/request-realm');

  const approval = defineAccountApproval<AgentRow>({
    loadRow: async (request, { params }, tx) => {
      const { agentId } = params as { agentId: string };
      const { agents } = request.server.repositories;
      const owned = [
        requestRealm(request).id,
        String(request.jwtPayload?.sub),
        agentId,
      ] as const;
      const row =
        tx === undefined
          ? await agents.findOwned(...owned)
          : await agents.lockOwned(...owned, tx);
      if (row === undefined) throw new NotFoundError('Agent', agentId);
      return { version: String(row.version), row };
    },
    render: ({ body, row }) => ({
      title: `Rename the agent ${row.handle}`,
      fields: [
        {
          label: 'Name',
          value: (body as { displayName: string }).displayName,
          before: row.displayName,
        },
      ],
    }),
    secretMembers: ['key'],
  });
  const route = (scope: FastifyInstance, operationId: string, url: string) => {
    const operation = accountOperation(
      {
        operationId,
        operationClass: 'write',
        permission: 'agents.write',
        freshAuthentication: 'none',
        actChain: 'refused',
        approval: 'passkey',
      },
      { approval }
    );
    scope.put<{
      Params: { agentId: string };
      Body: { displayName: string; key?: string };
    }>(url, {
      preValidation: operation.guard,
      config: { ...ACCOUNT_ROUTE_CONFIG, ...operation.config },
      schema: {
        description: 'Rename an agent (fixture).',
        tags: ['Account API'],
        security: familyTokenSecurity(),
        ...operation.schema,
        'x-qauth-stability': 'experimental',
        'x-qauth-errors': [400, 401, 403, 404],
        params: z.object({ agentId: z.uuid() }),
        body: z.strictObject({
          // Longer than the approval page shows, so that a call may not fit it.
          displayName: z.string().min(1).max(4096),
          key: z.string().max(4096).optional(),
        }),
        response: { 204: z.null() },
      },
      handler: async (request, reply) => {
        const { agentId } = request.params;
        const { displayName } = request.body;
        await runApproved(request, async (tx) => {
          const { agents } = scope.repositories;
          const realmId = requestRealm(request).id;
          const owner = String(request.jwtPayload?.sub);
          const row = await agents.lockOwned(realmId, owner, agentId, tx);
          if (row === undefined) throw new NotFoundError('Agent', agentId);
          await agents.update(
            realmId,
            agentId,
            { displayName },
            row.version,
            tx
          );
          runs.names.push(displayName);
          if (runs.fails) throw new Error('the operation failed (fixture)');
        });
        return reply.code(204).send(null);
      },
    });
  };
  return (scope) => {
    route(scope, APPROVED_RENAME, approvedRenamePath(':agentId'));
    route(scope, APPROVED_RELABEL, approvedRelabelPath(':agentId'));
  };
}
