import {
  TokenInspector,
  type TokenInspectorAnswer,
} from '@qauth-labs/ui/interactive';
import { createFileRoute, useRouter } from '@tanstack/react-router';

import { inspectTokenFn } from '../../server/actions/token-inspector';

export const Route = createFileRoute('/_authed/token-inspector')({
  component: TokenInspectorPage,
});

/**
 * The token inspector (#607, ADR-020 §5 criterion 3): a developer pastes a
 * token one of their clients was issued and reads what the realm says of it:
 * its type and key, its claims and times, and whether it, its session or its
 * key was revoked. The token goes to the portal's server in a request body,
 * and on to the developer API in one: never in an address, and the page forgets
 * it as the inspection starts. A token of another developer's client, one the
 * realm did not issue and a string that is no token get one answer, with
 * nothing of what they claim.
 *
 * The inspection of an agent's token has a place for its Authority Tree (the
 * `renderAuthorityTree` slot of the inspector, #723), unused until that beta.
 */
function TokenInspectorPage() {
  const router = useRouter();

  async function inspect(token: string): Promise<TokenInspectorAnswer> {
    const answer = await inspectTokenFn({ data: { token } });
    if (answer.kind === 'unauthenticated') {
      await router.navigate({ to: '/login' });
      return { kind: 'failed' };
    }
    return answer;
  }

  return (
    <main className="mx-auto max-w-3xl px-6 py-10">
      <div className="mb-8">
        <h1 className="text-foreground text-3xl leading-tight">
          Token inspector
        </h1>
        <p className="text-body mt-2 text-sm">
          Paste a token issued to one of your clients to see what it is, which
          key signed it, what it claims and whether anything has ended it. It
          reads the token as a report: it does not make the token work, and the
          token is not kept.
        </p>
      </div>
      <TokenInspector inspect={inspect} />
    </main>
  );
}
