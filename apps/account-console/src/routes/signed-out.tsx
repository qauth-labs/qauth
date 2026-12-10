import { Heading, Text } from '@qauth-labs/ui';
import { createFileRoute } from '@tanstack/react-router';

import { ConsoleShell, pageTitle } from '../components/console-shell';

/** The signed-out page's heading, which says why nothing else opens. */
export const SIGNED_OUT_HEADING = 'Sign-in is not set up yet';

/**
 * The signed-out page, `/signed-out`: where every protected route sends a
 * browser that has no session (`src/session.ts`). Sign-in comes with the
 * sessions area; until then the page says so, and offers nothing to click.
 */
export const Route = createFileRoute('/signed-out')({
  head: () => ({ meta: [{ title: pageTitle('Signed out') }] }),
  component: SignedOutPage,
});

function SignedOutPage() {
  return (
    <ConsoleShell>
      <section aria-labelledby="signed-out-heading" className="flex flex-col gap-4">
        <Heading level={1} id="signed-out-heading">
          {SIGNED_OUT_HEADING}
        </Heading>
        <Text>You are signed out.</Text>
        <Text>
          This version of the account console cannot sign you in, so none of its pages open yet.
        </Text>
      </section>
    </ConsoleShell>
  );
}
