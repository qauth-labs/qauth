import {
  SECURITY_HEADERS,
  type SecurityHeaderEntry,
} from '@qauth-labs/shared-admin-settings';
import { Link, Text } from '@qauth-labs/ui';
import { type Translator, useTranslator } from '@qauth-labs/ui/i18n';
import { createFileRoute } from '@tanstack/react-router';

import { ScreenHeading } from '../../../components/administration';
import {
  ConsoleShell,
  headTranslator,
  pageTitle,
} from '../../../components/console-shell';
import { useConsoleView } from '../../_signed-in';

/** Where docs.qauth.dev explains the headers: the section the docs site renders for them. */
export const SECURITY_HEADERS_DOCS =
  'https://docs.qauth.dev/operate/browser-security/#response-security-headers-issue-113';

/**
 * The security headers page, `/settings/security-headers` (#695, ADR-020 §5):
 * the headers the auth server sets on every answer, read-only, as the
 * generated list holds them (`SECURITY_HEADERS`): each with its value, the
 * deployment keys that change it, what it does and the docs. They are fixed
 * in the server's code or by the deployment, never by a realm, so nothing here
 * can be changed.
 */
export const Route = createFileRoute('/_signed-in/settings/security-headers')({
  head: ({ matches }) => {
    const translator = headTranslator(matches);
    return {
      meta: [
        {
          title: pageTitle(
            translator,
            translator.t('admin.security-headers.title')
          ),
        },
      ],
    };
  },
  component: Page,
});

/** What a header does. Each key is written out, so the catalog check reads it. */
function explanation(t: Translator['t'], name: string): string {
  switch (name) {
    case 'content-security-policy':
      return t('admin.security-headers.explain.content-security-policy');
    case 'cross-origin-opener-policy':
      return t('admin.security-headers.explain.cross-origin-opener-policy');
    case 'cross-origin-resource-policy':
      return t('admin.security-headers.explain.cross-origin-resource-policy');
    case 'origin-agent-cluster':
      return t('admin.security-headers.explain.origin-agent-cluster');
    case 'referrer-policy':
      return t('admin.security-headers.explain.referrer-policy');
    case 'strict-transport-security':
      return t('admin.security-headers.explain.strict-transport-security');
    case 'x-content-type-options':
      return t('admin.security-headers.explain.x-content-type-options');
    case 'x-dns-prefetch-control':
      return t('admin.security-headers.explain.x-dns-prefetch-control');
    case 'x-download-options':
      return t('admin.security-headers.explain.x-download-options');
    case 'x-frame-options':
      return t('admin.security-headers.explain.x-frame-options');
    case 'x-permitted-cross-domain-policies':
      return t(
        'admin.security-headers.explain.x-permitted-cross-domain-policies'
      );
    case 'x-xss-protection':
      return t('admin.security-headers.explain.x-xss-protection');
    default:
      return t('admin.security-headers.explain.other');
  }
}

function Page() {
  const { t } = useTranslator();
  const view = useConsoleView();
  return (
    <ConsoleShell view={view} current="settings-security-headers">
      <section
        aria-labelledby="security-headers-heading"
        className="flex flex-col gap-6"
      >
        <ScreenHeading
          id="security-headers-heading"
          heading={t('admin.security-headers.heading')}
          body={t('admin.security-headers.body')}
        />
        <ul className="flex flex-col">
          {SECURITY_HEADERS.headers.map((header) => (
            <HeaderRow key={header.name} header={header} />
          ))}
        </ul>
      </section>
    </ConsoleShell>
  );
}

/** One header: its name, value, deployment keys, what it does and the docs. */
function HeaderRow({ header }: { readonly header: SecurityHeaderEntry }) {
  const { t } = useTranslator();
  return (
    <li
      data-header={header.name}
      className="border-border flex flex-col gap-2 border-b py-4"
    >
      <h2 className="text-foreground font-mono text-base font-semibold wrap-anywhere">
        {header.name}
      </h2>
      <dl className="grid gap-x-4 gap-y-1 text-sm sm:grid-cols-[max-content_1fr]">
        <dt className="text-muted-foreground">
          {t('admin.security-headers.value')}
        </dt>
        <dd className="m-0">
          <code className="font-mono wrap-anywhere">{header.value}</code>
        </dd>
        <dt className="text-muted-foreground">
          {t('admin.security-headers.keys')}
        </dt>
        <dd className="m-0">
          {header.deploymentKeys.length === 0 ? (
            t('admin.security-headers.fixed')
          ) : (
            <code className="font-mono wrap-anywhere">
              {header.deploymentKeys.join(', ')}
            </code>
          )}
        </dd>
      </dl>
      <Text size="sm">{explanation(t, header.name)}</Text>
      <Link
        href={SECURITY_HEADERS_DOCS}
        className="self-start text-sm"
        aria-label={t('admin.security-headers.docs-label', {
          header: header.name,
        })}
      >
        {t('admin.security-headers.docs')}
      </Link>
    </li>
  );
}
