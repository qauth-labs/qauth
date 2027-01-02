import { Alert, Heading, Link, Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';
import { createServerOnlyFn } from '@tanstack/react-start';

import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../components/console-shell';
import { EmptyState } from '../../components/empty-state';
import { loadServerInfo, type ServerInfoView } from '../../server/console-data';
import { useConsoleView } from '../_signed-in';

const serverInfo = createServerOnlyFn(loadServerInfo);

/** The code the plugin section offers until the server info lists the plugins. */
export const PLUGINS_SNIPPET = `import { createAdminClient } from '@qauth-labs/admin';

const admin = createAdminClient({ baseUrl, auth, dpopKey });
const { data } = await admin.plugins.list({ path: { realmId } });
for (const plugin of data.items) console.log(plugin.name, plugin.package);`;

/** The command the role-health section offers until the server info reports it. */
export const ROLE_HEALTH_SNIPPET =
  'curl --fail-with-body http://<node>:<port>/ready';

/**
 * The server info page, `/server-info` (#677): what the whole deployment
 * runs, read with `serverInfo.get`. An operator-realm admin sees the
 * version, the deployment switches and the resources that take an agent's token
 * as Bearer (both read-only), the experimental features that are on, and the installed plugins and the health of each role, which
 * show an empty state until the server reports them. A realm-local admin sees
 * that it is the operator realm's (ADR-020 §3): the admin API refuses it to
 * them.
 */
export const Route = createFileRoute('/_signed-in/server-info')({
  loader: () => serverInfo(),
  shouldReload: false,
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(translator, translator.t('admin.server-info.title')),
        },
      ],
    };
  },
  component: ServerInfoPage,
});

function ServerInfoPage() {
  const { t } = useTranslator();
  const view = useConsoleView();
  const info = Route.useLoaderData();
  return (
    <ConsoleShell view={view} current="server-info">
      <div className="flex flex-col gap-8">
        <section
          aria-labelledby="server-info-heading"
          className="flex flex-col gap-4"
        >
          <Heading level={1} id="server-info-heading">
            {t('admin.server-info.heading')}
          </Heading>
          <ServerInfoBody info={info} />
        </section>
        {info.kind === 'shown' ? (
          <>
            <EmptyState
              heading={t('admin.server-info.plugins.heading')}
              body={t('admin.server-info.plugins.body')}
              snippet={{
                label: t('admin.server-info.plugins.snippet'),
                code: PLUGINS_SNIPPET,
              }}
            />
            <EmptyState
              heading={t('admin.server-info.roles.heading')}
              body={t('admin.server-info.roles.body')}
              snippet={{
                label: t('admin.server-info.roles.snippet'),
                code: ROLE_HEALTH_SNIPPET,
              }}
            />
          </>
        ) : null}
      </div>
    </ConsoleShell>
  );
}

function ServerInfoBody({ info }: { readonly info: ServerInfoView }) {
  const { t } = useTranslator();
  if (info.kind === 'operator-only') {
    return <Alert variant="info">{t('admin.server-info.operator-only')}</Alert>;
  }
  if (info.kind === 'refused') {
    return <Alert variant="info">{t('admin.server-info.refused')}</Alert>;
  }
  if (info.kind === 'failed') {
    return (
      <Alert variant="error">
        {t('admin.server-info.failed')}
        {info.traceId === null ? null : (
          <> {t('admin.server-info.failed-trace', { traceId: info.traceId })}</>
        )}
      </Alert>
    );
  }
  const { version, switches, agentBearerLeafResources, experimental } =
    info.info;
  return (
    <>
      <Text>{t('admin.server-info.body')}</Text>
      <dl className="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-2">
        <dt className="text-body font-medium">
          {t('admin.server-info.version')}
        </dt>
        <dd className="text-foreground font-mono">{version}</dd>
      </dl>

      <section
        aria-labelledby="switches-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="switches-heading">
          {t('admin.server-info.switches.heading')}
        </Heading>
        <Text>{t('admin.server-info.switches.body')}</Text>
        {/* The names break anywhere, so the table fits a 360 px phone without scrolling. */}
        <table className="w-full border-collapse text-start text-sm">
          <thead>
            <tr className="border-border border-b">
              <th scope="col" className="py-2 pe-4 font-semibold">
                {t('admin.server-info.switches.name')}
              </th>
              <th scope="col" className="py-2 pe-4 font-semibold">
                {t('admin.server-info.switches.state')}
              </th>
              <th scope="col" className="py-2 font-semibold">
                {t('admin.server-info.switches.default')}
              </th>
            </tr>
          </thead>
          <tbody>
            {switches.map((entry) => (
              <tr key={entry.name} className="border-border border-b align-top">
                <th scope="row" className="py-2 pe-4 font-normal">
                  <code className="font-mono break-all">{entry.name}</code>
                  <Text className="text-body text-xs">{entry.description}</Text>
                </th>
                <td className="py-2 pe-4">
                  {t('admin.server-info.switches.value', {
                    enabled: String(entry.enabled),
                  })}
                </td>
                <td className="py-2">
                  {t('admin.server-info.switches.value', {
                    enabled: String(entry.enabledByDefault),
                  })}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section aria-labelledby="bearer-heading" className="flex flex-col gap-3">
        <Heading level={2} id="bearer-heading">
          {t('admin.server-info.bearer.heading')}
        </Heading>
        {agentBearerLeafResources.length === 0 ? (
          <Text>{t('admin.server-info.bearer.none')}</Text>
        ) : (
          <>
            <Text>{t('admin.server-info.bearer.body')}</Text>
            <ul
              aria-labelledby="bearer-heading"
              className="flex flex-col gap-1"
            >
              {agentBearerLeafResources.map((resource) => (
                <li key={resource}>
                  <code className="font-mono break-all">{resource}</code>
                </li>
              ))}
            </ul>
          </>
        )}
      </section>

      <section
        aria-labelledby="experimental-heading"
        className="flex flex-col gap-3"
      >
        <Heading level={2} id="experimental-heading">
          {t('admin.server-info.experimental.heading')}
        </Heading>
        {experimental.length === 0 ? (
          <Text>{t('admin.server-info.experimental.none')}</Text>
        ) : (
          <ul className="flex flex-col gap-3">
            {experimental.map((feature) => (
              <li key={feature.feature} className="flex flex-col gap-1">
                <Text className="font-semibold">{feature.title}</Text>
                <Text>{feature.description}</Text>
                <Link href={feature.docs}>
                  {t('admin.server-info.experimental.docs', {
                    feature: feature.feature,
                  })}
                </Link>
              </li>
            ))}
          </ul>
        )}
      </section>
    </>
  );
}
