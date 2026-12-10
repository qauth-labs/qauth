import type { Interaction } from '@qauth-labs/shared-interaction-client';
import { Card, CardContent, CardHeader, Heading, PageShell, Text } from '@qauth-labs/ui';

/** `urn:qauth:ia:<name>:v1-rc.<M>`: a step name of the contract this app was built on. */
const STEP_URN = /^urn:qauth:ia:([a-z][a-z0-9_]{0,62}):v1-rc\.0$/;

/** A step's short name (`identifier`), or `unknown` for a name of another contract. */
export function stepShortName(step: string): string {
  return STEP_URN.exec(step)?.[1] ?? 'unknown';
}

/**
 * The start page: the ceremony page of one interaction, `/ui/interaction/{id}`,
 * where the authorization endpoint sends the browser (ADR-019 Decision 6).
 * It renders from the step read alone. The sign-in screens come with the
 * core beta (ADR-020 §7); until then it names the current step and nothing
 * else, and holds no form.
 */
export function StartPage({ interaction }: { interaction: Interaction }) {
  return (
    <PageShell>
      <Card data-step={stepShortName(interaction.step)}>
        <CardHeader>
          {/* CardTitle is an h3: a page's one title is its h1. */}
          <Heading level={1}>Sign in</Heading>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <Text>This version of the sign-in pages cannot show this step yet.</Text>
          <Text tone="muted" size="sm">
            Step: <code>{stepShortName(interaction.step)}</code>
          </Text>
        </CardContent>
      </Card>
    </PageShell>
  );
}
