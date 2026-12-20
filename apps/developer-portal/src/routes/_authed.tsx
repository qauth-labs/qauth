import { Button } from '@qauth-labs/ui';
import { createFileRoute, Link, Outlet, redirect } from '@tanstack/react-router';

import { PortalSearch } from '../components/portal-search';
import { currentUserFn } from '../server/actions/current-user';
import type { UserInfoData } from '../server/auth-server-client';

export const Route = createFileRoute('/_authed')({
  beforeLoad: async () => {
    const result = await currentUserFn();
    if (result === null) {
      throw redirect({ to: '/login' });
    }
    return { user: result.user };
  },
  component: AuthedLayout,
});

function AuthedLayout() {
  const { user } = Route.useRouteContext() as { user: UserInfoData };

  return (
    <div className="bg-background min-h-screen">
      <header className="border-border bg-card border-b px-6 py-3">
        <div className="mx-auto flex max-w-5xl flex-wrap items-center justify-between gap-x-6 gap-y-2">
          <div className="flex flex-wrap items-center gap-x-6 gap-y-1">
            <span className="font-display text-foreground text-xl whitespace-nowrap">
              QAuth Developer Portal
            </span>
            <nav className="flex flex-wrap items-center gap-x-4 gap-y-1">
              <Link to="/clients" className="text-body hover:text-foreground text-sm">
                Clients
              </Link>
              {/*
                #366: the consent screen had no link anywhere in the portal, so
                a developer could only reach it by typing the URL. Between that
                and having no test, nothing exercised the page and its 401 went
                unnoticed.
              */}
              <Link to="/consents" className="text-body hover:text-foreground text-sm">
                Authorized apps
              </Link>
              {/* #604: what a realm makes of a client's metadata document. */}
              <Link to="/cimd" className="text-body hover:text-foreground text-sm">
                Validate CIMD
              </Link>
              {/* #605: the MCP servers and APIs that take the realm's tokens. */}
              <Link to="/resource-servers" className="text-body hover:text-foreground text-sm">
                Resource servers
              </Link>
              {/* #607: what a pasted token of the developer's clients says. */}
              <Link to="/token-inspector" className="text-body hover:text-foreground text-sm">
                Token inspector
              </Link>
              {/* #715: a code + PKCE run against one of the developer's clients. */}
              <Link to="/flow-test" className="text-body hover:text-foreground text-sm">
                Flow test
              </Link>
            </nav>
          </div>
          <div className="flex min-w-0 flex-wrap items-center gap-x-4 gap-y-2">
            {/* #607: one search box; its trigger links to the search page, which needs no script. */}
            <PortalSearch />
            <span className="text-muted-foreground min-w-0 text-sm wrap-anywhere">
              {user.email ?? user.sub}
            </span>
            {/*
              #710: a form post to the server route, not a server function:
              the server revokes the refresh token, drops the session, clears
              the cookie and sends the browser to the realm's end-session
              endpoint in a redirect, so the ID token that endpoint takes as
              its hint never reaches the page's code.
            */}
            <form method="post" action="/auth/logout">
              <Button variant="ghost" size="sm" type="submit">
                Log out
              </Button>
            </form>
          </div>
        </div>
      </header>

      <Outlet />
    </div>
  );
}
