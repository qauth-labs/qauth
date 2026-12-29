import {
  buttonVariants,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@qauth-labs/ui';
import { createFileRoute, Link, type LinkProps } from '@tanstack/react-router';

import type { UserInfoData } from '../../server/auth-server-client';

export const Route = createFileRoute('/_authed/dashboard')({
  component: DashboardPage,
});

/** One tool of the portal: what it is for, and the link that opens it. */
interface Tool {
  title: string;
  description: string;
  to: LinkProps['to'];
  /** The link's words: they say where it goes, read on their own. */
  action: string;
}

/**
 * What a developer does here (#1512). A client's API keys are managed on the
 * client's own page, so their card leads to the client list.
 */
const TOOLS: readonly Tool[] = [
  {
    title: 'OAuth Clients',
    description: 'Manage applications that use QAuth for authentication.',
    to: '/clients',
    action: 'Manage clients',
  },
  {
    title: 'API Keys',
    description:
      'Create and revoke static keys for a development client. They are on the client’s own page.',
    to: '/clients',
    action: 'Pick a client',
  },
  {
    title: 'Resource Servers',
    description:
      'Register an MCP server or an API that accepts this realm’s access tokens.',
    to: '/resource-servers',
    action: 'Manage resource servers',
  },
  {
    title: 'CIMD Validator',
    description:
      'See what this realm makes of a Client ID Metadata Document, with a hint at the fix for each problem.',
    to: '/cimd',
    action: 'Validate a document',
  },
  {
    title: 'Token Inspector',
    description:
      'See what a token issued to one of your clients claims, and whether it was ended.',
    to: '/token-inspector',
    action: 'Inspect a token',
  },
];

function DashboardPage() {
  const { user } = Route.useRouteContext() as { user: UserInfoData };

  return (
    <main className="mx-auto max-w-5xl px-6 py-10">
      <h1 className="text-foreground mb-8 text-3xl leading-tight wrap-anywhere">
        Welcome, {user.email ?? user.sub}
      </h1>

      <div className="grid gap-6 sm:grid-cols-2">
        {TOOLS.map((tool) => (
          <Card key={tool.title}>
            <CardHeader>
              <CardTitle>{tool.title}</CardTitle>
              <CardDescription>{tool.description}</CardDescription>
            </CardHeader>
            <CardContent>
              <Link
                to={tool.to}
                className={buttonVariants({ variant: 'outline' })}
              >
                {tool.action}
              </Link>
            </CardContent>
          </Card>
        ))}
      </div>
    </main>
  );
}
