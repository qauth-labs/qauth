import { Button, Card, CardHeader, CardTitle } from '@qauth-labs/ui';
import { createFileRoute, Link, redirect } from '@tanstack/react-router';

import { resourceServerErrorMessage } from '../../components/resource-server-error';
import { ResourceServerStatusLabel } from '../../components/resource-server-status';
import { listResourceServersFn } from '../../server/actions/resource-servers';

export const Route = createFileRoute('/_authed/resource-servers/')({
  loader: async () => {
    const result = await listResourceServersFn();
    if (!result.ok && result.error.code === 'UNAUTHENTICATED')
      throw redirect({ to: '/login' });
    return result;
  },
  component: ResourceServerListPage,
});

/**
 * The developer's resource servers (#605, ADR-020 §3): an MCP server or an
 * API that takes the realm's access tokens, each with where it stands. A new
 * one waits for an administrator's approval while the realm asks for one.
 */
function ResourceServerListPage() {
  const result = Route.useLoaderData();

  return (
    <main className="mx-auto max-w-5xl px-6 py-10">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-4">
        <h1 className="text-foreground text-3xl leading-tight">
          Resource servers
        </h1>
        <Link to="/resource-servers/new">
          <Button type="button">Register a resource server</Button>
        </Link>
      </div>
      <p className="text-body mb-8 max-w-3xl text-sm">
        A resource server is an MCP server or an API that accepts this realm’s
        access tokens. Once it is approved, an agent or an app asks for a token
        for its URL, with the scopes it defines.
      </p>

      {!result.ok ? (
        <p
          role="alert"
          className="rounded-control bg-destructive-surface text-destructive px-3 py-2 text-sm"
        >
          {resourceServerErrorMessage(result.error)}
        </p>
      ) : result.data.resourceServers.length === 0 ? (
        <Card>
          <CardHeader>
            <p className="text-body text-sm">
              You have not registered a resource server yet. Register your MCP
              server to see the metadata it publishes and the code that protects
              it.
            </p>
          </CardHeader>
        </Card>
      ) : (
        <ul className="space-y-3">
          {result.data.resourceServers.map((server) => (
            <li key={server.id}>
              <Link
                to="/resource-servers/$resourceServerId"
                params={{ resourceServerId: server.id }}
                className="block"
              >
                <Card className="hover:border-ring transition-colors">
                  <CardHeader className="flex-row flex-wrap items-center justify-between gap-2 space-y-0">
                    <div className="min-w-0">
                      <CardTitle>{server.name ?? server.resource}</CardTitle>
                      <code className="text-muted-foreground text-xs wrap-anywhere">
                        {server.resource}
                      </code>
                    </div>
                    <div className="text-muted-foreground text-end text-xs">
                      <ResourceServerStatusLabel status={server.status} />
                      <div className="mt-1">
                        {server.scopes.length === 1
                          ? '1 scope'
                          : `${server.scopes.length} scopes`}
                      </div>
                    </div>
                  </CardHeader>
                </Card>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </main>
  );
}
