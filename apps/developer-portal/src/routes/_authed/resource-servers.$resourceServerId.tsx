import { Alert, CopyField } from '@qauth-labs/ui';
import {
  protectApiSnippet,
  protectedResourceMetadata,
} from '@qauth-labs/ui/sdk-snippets';
import { createFileRoute, Link, redirect } from '@tanstack/react-router';

import { resourceServerErrorMessage } from '../../components/resource-server-error';
import { ResourceServerStatusNotice } from '../../components/resource-server-status';
import { portalIssuerFn } from '../../server/actions/portal-issuer';
import { getResourceServerFn } from '../../server/actions/resource-servers';
import type { ResourceServer } from '../../server/auth-server-client';

export const Route = createFileRoute(
  '/_authed/resource-servers/$resourceServerId'
)({
  loader: async ({ params }) => {
    const [result, { issuer }] = await Promise.all([
      getResourceServerFn({ data: { id: params.resourceServerId } }),
      portalIssuerFn(),
    ]);
    if (!result.ok && result.error.code === 'UNAUTHENTICATED')
      throw redirect({ to: '/login' });
    return { result, issuer };
  },
  component: ResourceServerPage,
});

/**
 * One resource server (#605): where it stands, the scopes it defines, the
 * protected resource metadata (RFC 9728) it publishes and the resource-guard
 * configuration that publishes it, ready to copy. The metadata is what
 * resource-guard serves for that configuration.
 */
function ResourceServerPage() {
  const { result, issuer } = Route.useLoaderData();

  return (
    <main className="mx-auto max-w-3xl px-6 py-10">
      <div className="mb-6">
        <Link
          to="/resource-servers"
          className="text-primary-text text-sm underline-offset-4 hover:underline"
        >
          ← Back to resource servers
        </Link>
      </div>
      {result.ok ? (
        <ResourceServerDetails server={result.data} issuer={issuer} />
      ) : (
        <>
          <h1 className="text-foreground mb-6 text-3xl leading-tight">
            Resource server
          </h1>
          <Alert
            variant="error"
            title="The resource server could not be shown."
          >
            <p>{resourceServerErrorMessage(result.error)}</p>
          </Alert>
        </>
      )}
    </main>
  );
}

function ResourceServerDetails({
  server,
  issuer,
}: {
  server: ResourceServer;
  issuer: string | null;
}) {
  const scopes = server.scopes.map((entry) => entry.scope);
  const published =
    issuer === null
      ? undefined
      : protectedResourceMetadata({
          resource: server.resource,
          issuer,
          scopes,
        });
  const snippet = protectApiSnippet({
    resource: server.resource,
    scopes,
    ...(issuer === null ? {} : { issuer }),
  });

  return (
    <div className="flex flex-col gap-8">
      <div>
        <h1 className="text-foreground text-3xl leading-tight wrap-anywhere">
          {server.name ?? server.resource}
        </h1>
        <code className="text-muted-foreground mt-1 block text-sm wrap-anywhere">
          {server.resource}
        </code>
      </div>

      <ResourceServerStatusNotice status={server.status} />

      <section aria-labelledby="scopes-heading" className="flex flex-col gap-3">
        <h2 id="scopes-heading" className="text-foreground text-xl">
          Scopes
        </h2>
        <ul className="divide-border border-border rounded-control divide-y border">
          {server.scopes.map((entry) => (
            <li key={entry.scope} className="flex flex-col gap-0.5 px-4 py-3">
              <code className="text-foreground text-sm wrap-anywhere">
                {entry.scope}
              </code>
              <span className="text-body text-sm">
                {`${entry.text['en'] ?? Object.values(entry.text)[0] ?? ''}${entry.sensitive ? ' (sensitive)' : ''}`}
              </span>
            </li>
          ))}
        </ul>
      </section>

      <section
        aria-labelledby="metadata-heading"
        className="flex flex-col gap-3"
      >
        <h2 id="metadata-heading" className="text-foreground text-xl">
          Protected resource metadata
        </h2>
        <p className="text-body text-sm">
          Your server publishes this document (RFC 9728) at the URL below, so an
          MCP client that gets a 401 from it learns where to ask for a token.
          resource-guard serves it for you with the configuration further down.
        </p>
        {published === undefined ? (
          <Alert variant="info" title="The realm’s issuer is not known here.">
            <p>
              The portal is not set up with the realm it signs you in to, so it
              cannot write the document. resource-guard still writes it from the
              configuration below.
            </p>
          </Alert>
        ) : (
          <>
            <CopyField label="Metadata URL" value={published.url} />
            <CopyField
              label="Metadata document"
              value={JSON.stringify(published.metadata, null, 2)}
              multiline
            />
          </>
        )}
      </section>

      <section aria-labelledby="guard-heading" className="flex flex-col gap-3">
        <h2 id="guard-heading" className="text-foreground text-xl">
          Protect your server
        </h2>
        <CopyField
          label={`Install ${snippet.packageName}`}
          value={snippet.install}
        />
        <CopyField
          label={`Configure ${snippet.packageName}`}
          value={snippet.code}
          multiline
        />
        <a
          href={snippet.guide}
          className="text-primary-text text-sm underline-offset-4 hover:underline"
          target="_blank"
          rel="noreferrer"
        >
          Read the resource-guard guide
        </a>
      </section>
    </div>
  );
}
