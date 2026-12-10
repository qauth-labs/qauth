import { Heading, Text } from '@qauth-labs/ui';
import { createFileRoute } from '@tanstack/react-router';

import { ConsoleShell, pageTitle } from '../../components/console-shell';

/** The start page's heading. */
export const OVERVIEW_HEADING = 'Your account';

/**
 * The console's start page, `/`, for a signed-in person. No session exists
 * yet, so it never renders: its route redirects first. Its sections come with
 * the account API.
 */
export const Route = createFileRoute('/_signed-in/')({
  head: () => ({ meta: [{ title: pageTitle('Overview') }] }),
  component: OverviewPage,
});

function OverviewPage() {
  return (
    <ConsoleShell>
      <Heading level={1}>{OVERVIEW_HEADING}</Heading>
      <Text>The sections of your account come in a later version.</Text>
    </ConsoleShell>
  );
}
