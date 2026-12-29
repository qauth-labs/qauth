import { Alert, Heading, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { TokenInspector } from '@qauth-labs/ui/interactive';
import { createFileRoute } from '@tanstack/react-router';

import { inspectToken } from '../../components/console-search';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import { useConsoleView } from '../_signed-in';

/**
 * The token inspector, `/token-inspector` (#607): a token pasted here is posted once to
 * `POST /actions/inspect-token`, which asks the admin API what the realm the pages act on says of
 * it (`tokens.inspect`): its type, the realm key that signed it and that key's state, its claims,
 * and whether it, its session or its key was revoked. A token the realm did not issue gets one
 * sentence and nothing of what it claims. The token never reaches a URL, a log line or the page
 * again. The inspection needs JavaScript, as every action of the console does.
 */
export const Route = createFileRoute('/_signed-in/token-inspector')({
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(
            translator,
            translator.t('admin.token-inspector.title')
          ),
        },
      ],
    };
  },
  component: TokenInspectorPage,
});

function TokenInspectorPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  return (
    <ConsoleShell view={view} current="token-inspector">
      <section
        aria-labelledby="token-inspector-heading"
        className="flex flex-col gap-6"
      >
        <div className="flex flex-col gap-2">
          <Heading level={1} id="token-inspector-heading">
            {t('admin.token-inspector.heading')}
          </Heading>
          <Text>
            {t('admin.token-inspector.intro', { realm: view.selected.name })}
          </Text>
        </div>
        <noscript>
          <Alert variant="info">
            {t('admin.token-inspector.needs-script')}
          </Alert>
        </noscript>
        <TokenInspector
          inspect={(token) => inspectToken(view, token)}
          notIssuedMessage={t('admin.token-inspector.not-issued')}
        />
      </section>
    </ConsoleShell>
  );
}
