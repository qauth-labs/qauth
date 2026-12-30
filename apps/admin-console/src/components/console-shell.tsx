import { AppShell, Button, buttonVariants, Text } from '@qauth-labs/ui';
import {
  SOURCE_LOCALE,
  type Translator,
  translatorFor,
  useTranslator,
} from '@qauth-labs/ui/i18n';
import { rootRouteId } from '@tanstack/react-router';
import { type ReactNode, useId } from 'react';

import type { ConsoleView } from '../server/console-data';
import { environmentPairOf, promotionHref } from '../server/realm-file-path';
import { ConsolePalette } from './console-search';

/** The console's sections, in the navigation's order. */
export type ConsoleSection =
  | 'overview'
  | 'users'
  | 'roles'
  | 'groups'
  | 'realm-sessions'
  | 'clients'
  | 'scopes'
  | 'resource-servers'
  | 'identity-providers'
  | 'user-events'
  | 'admin-events'
  | 'webhooks'
  | 'token-inspector'
  | 'keys'
  | 'approvals'
  | 'admins'
  | 'admin-roles'
  | 'two-admin'
  | 'realm-file'
  | 'settings-login'
  | 'settings-sign-in'
  | 'settings-password'
  | 'settings-brute-force'
  | 'settings-environment'
  | 'settings-self-registration'
  | 'settings-resource-servers'
  | 'settings-sessions'
  | 'settings-email'
  | 'settings-retention'
  | 'settings-brand'
  | 'settings-localization'
  | 'settings-user-profile'
  | 'settings-security-headers'
  | 'realms'
  | 'service-accounts'
  | 'server-info';

/** Each section's page, and whether only an operator-realm admin sees it (ADR-020 §3). */
const SECTIONS: ReadonlyArray<{
  readonly id: ConsoleSection;
  readonly path: string;
  readonly operatorOnly: boolean;
}> = [
  { id: 'overview', path: '/', operatorOnly: false },
  // The realm's accounts (#681).
  { id: 'users', path: '/users', operatorOnly: false },
  // The realm's roles and flat groups (#683).
  { id: 'roles', path: '/roles', operatorOnly: false },
  { id: 'groups', path: '/groups', operatorOnly: false },
  // The realm's sessions, live and ended, and its sign-out (#1510).
  { id: 'realm-sessions', path: '/sessions', operatorOnly: false },
  // The realm's clients (#701).
  { id: 'clients', path: '/clients', operatorOnly: false },
  // The realm's scope catalog (#702).
  { id: 'scopes', path: '/scopes', operatorOnly: false },
  // The realm's resource servers, and the queue of the ones waiting for an admin (#705).
  { id: 'resource-servers', path: '/resource-servers', operatorOnly: false },
  // The realm's upstream identity providers, and the installed plugins (#714).
  {
    id: 'identity-providers',
    path: '/identity-providers',
    operatorOnly: false,
  },
  // The realm's user events and admin events (#706).
  { id: 'user-events', path: '/user-events', operatorOnly: false },
  { id: 'admin-events', path: '/admin-events', operatorOnly: false },
  // The realm's webhooks, which send its events elsewhere (#1509).
  { id: 'webhooks', path: '/webhooks', operatorOnly: false },
  // The token inspector (#607): what the realm says of a pasted token.
  { id: 'token-inspector', path: '/token-inspector', operatorOnly: false },
  // The realm's keys, their rotation and emergency retirement (#1510).
  { id: 'keys', path: '/keys', operatorOnly: false },
  // The approval requests, and the realm's two-admin rule (#680).
  { id: 'approvals', path: '/approvals', operatorOnly: false },
  { id: 'admins', path: '/admins', operatorOnly: false },
  { id: 'admin-roles', path: '/admin-roles', operatorOnly: false },
  { id: 'two-admin', path: '/two-admin', operatorOnly: false },
  // The realm file: its export, and the review and import of one (#707).
  { id: 'realm-file', path: '/realm-file', operatorOnly: false },
  // The realm's settings (#695): its policies by area, then the security headers, read-only.
  { id: 'settings-login', path: '/settings/login', operatorOnly: false },
  // The sign-in policy, the environment and self-registration (#696).
  { id: 'settings-sign-in', path: '/settings/sign-in', operatorOnly: false },
  { id: 'settings-password', path: '/settings/password', operatorOnly: false },
  {
    id: 'settings-brute-force',
    path: '/settings/brute-force',
    operatorOnly: false,
  },
  {
    id: 'settings-environment',
    path: '/settings/environment',
    operatorOnly: false,
  },
  {
    id: 'settings-self-registration',
    path: '/settings/self-registration',
    operatorOnly: false,
  },
  // Whether a developer's new resource server waits for an admin (#705).
  {
    id: 'settings-resource-servers',
    path: '/settings/resource-servers',
    operatorOnly: false,
  },
  { id: 'settings-sessions', path: '/settings/sessions', operatorOnly: false },
  { id: 'settings-email', path: '/settings/email', operatorOnly: false },
  {
    id: 'settings-retention',
    path: '/settings/retention',
    operatorOnly: false,
  },
  { id: 'settings-brand', path: '/settings/brand', operatorOnly: false },
  {
    id: 'settings-localization',
    path: '/settings/localization',
    operatorOnly: false,
  },
  // The realm's user profile schema (#697).
  {
    id: 'settings-user-profile',
    path: '/settings/user-profile',
    operatorOnly: false,
  },
  {
    id: 'settings-security-headers',
    path: '/settings/security-headers',
    operatorOnly: false,
  },
  // The deployment's realms: create, hosts, the paired sandbox and delete (#1505).
  { id: 'realms', path: '/realms', operatorOnly: true },
  // Service accounts live in the operator realm (#679).
  { id: 'service-accounts', path: '/service-accounts', operatorOnly: true },
  { id: 'server-info', path: '/server-info', operatorOnly: true },
];

/** A section's name in the navigation. Each key is written out, so the catalog check reads it. */
function sectionName(t: Translator['t'], section: ConsoleSection): string {
  switch (section) {
    case 'overview':
      return t('admin.nav.overview');
    case 'users':
      return t('admin.nav.users');
    case 'roles':
      return t('admin.nav.roles');
    case 'groups':
      return t('admin.nav.groups');
    case 'realm-sessions':
      return t('admin.nav.realm-sessions');
    case 'clients':
      return t('admin.nav.clients');
    case 'scopes':
      return t('admin.nav.scopes');
    case 'resource-servers':
      return t('admin.nav.resource-servers');
    case 'identity-providers':
      return t('admin.nav.identity-providers');
    case 'user-events':
      return t('admin.nav.user-events');
    case 'admin-events':
      return t('admin.nav.admin-events');
    case 'webhooks':
      return t('admin.nav.webhooks');
    case 'token-inspector':
      return t('admin.nav.token-inspector');
    case 'keys':
      return t('admin.nav.keys');
    case 'approvals':
      return t('admin.nav.approvals');
    case 'admins':
      return t('admin.nav.admins');
    case 'admin-roles':
      return t('admin.nav.admin-roles');
    case 'two-admin':
      return t('admin.nav.two-admin');
    case 'realm-file':
      return t('admin.nav.realm-file');
    case 'settings-login':
      return t('admin.nav.settings-login');
    case 'settings-sign-in':
      return t('admin.nav.settings-sign-in');
    case 'settings-password':
      return t('admin.nav.settings-password');
    case 'settings-brute-force':
      return t('admin.nav.settings-brute-force');
    case 'settings-environment':
      return t('admin.nav.settings-environment');
    case 'settings-self-registration':
      return t('admin.nav.settings-self-registration');
    case 'settings-resource-servers':
      return t('admin.nav.settings-resource-servers');
    case 'settings-sessions':
      return t('admin.nav.settings-sessions');
    case 'settings-email':
      return t('admin.nav.settings-email');
    case 'settings-retention':
      return t('admin.nav.settings-retention');
    case 'settings-brand':
      return t('admin.nav.settings-brand');
    case 'settings-localization':
      return t('admin.nav.settings-localization');
    case 'settings-user-profile':
      return t('admin.nav.settings-user-profile');
    case 'settings-security-headers':
      return t('admin.nav.settings-security-headers');
    case 'realms':
      return t('admin.nav.realms');
    case 'service-accounts':
      return t('admin.nav.service-accounts');
    case 'server-info':
      return t('admin.nav.server-info');
  }
}

/** The path of a section's page for the realm the pages act on: the realm stays picked across sections. */
export function sectionHref(path: string, view: ConsoleView): string {
  return view.selected.id === view.realm.id
    ? path
    : `${path}?${new URLSearchParams({ realm: view.selected.id }).toString()}`;
}

/**
 * The admin console's page: `libs/ui`'s `AppShell`, desktop first, which
 * still works on a 360 px phone (ADR-020 §5, criterion 7).
 *
 * Signed in (`view`), it carries:
 * - the navigation by section, each a link that loads the whole page (the
 *   console's pages load on the server: `server/console-data.ts`), the
 *   current one marked `aria-current="page"`; an admin of a realm other than
 *   the operator realm sees only what concerns their realm;
 * - the search box (#607): the command palette, opened with Ctrl+K or ⌘K, a
 *   link to the search page without JavaScript;
 * - the realm selector, for an operator-realm admin with more than one realm
 *   to pick from: a form that reloads the page for the realm picked;
 * - the Sandbox/Live switch (ADM-06), for an operator-realm admin on a realm
 *   paired with a sandbox, or on the sandbox (ADR-019 Decision 11): Live and
 *   Sandbox open the page for each realm of the pair, and "Promote to live"
 *   opens the review of the sandbox's promotion (#707);
 *   `environmentSwitch` puts another in its place. A page that acts on the
 *   realm its address names (`ownRealm`, a realm's page: #1505) shows neither
 *   the selector nor the switch: they would name another realm than the page
 *   changes;
 * - who is signed in, and the sign-out form, with the session's check value.
 *
 * Every control is a native link, button or select inside a form: the shell
 * works by keyboard alone and without JavaScript.
 */
export function ConsoleShell({
  children,
  view,
  current,
  environmentSwitch,
  ownRealm = false,
}: {
  readonly children: ReactNode;
  readonly view?: ConsoleView;
  readonly current?: ConsoleSection;
  readonly environmentSwitch?: ReactNode;
  readonly ownRealm?: boolean;
}) {
  const { t } = useTranslator();
  // The console's name, in its header and its page titles.
  const name = t('admin.name');
  const sections =
    view === undefined
      ? []
      : SECTIONS.filter((s) => view.operator || !s.operatorOnly);
  return (
    <AppShell
      layout="desktop-first"
      header={
        <Text as="span" className="text-foreground font-semibold">
          {name}
        </Text>
      }
      headerActions={
        view === undefined ? undefined : (
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            {/* The search box (#607): a link to the search page without JavaScript. */}
            <ConsolePalette view={view} />
            {!ownRealm && view.operator && view.realms.length > 1 ? (
              <RealmSelector view={view} />
            ) : null}
            {/* The Sandbox/Live switch (ADM-06). */}
            {ownRealm ? null : (
              <div data-slot="environment-switch" className="contents">
                {environmentSwitch ?? (
                  <EnvironmentSwitch view={view} current={current} />
                )}
              </div>
            )}
            <SignOut view={view} />
          </div>
        )
      }
      navigationLabel={name}
      navigation={
        sections.length === 0 || view === undefined ? undefined : (
          <ul>
            {sections.map((section) => (
              <li key={section.id}>
                <a
                  href={sectionHref(section.path, view)}
                  aria-current={section.id === current ? 'page' : undefined}
                >
                  {sectionName(t, section.id)}
                </a>
              </li>
            ))}
          </ul>
        )
      }
    >
      {children}
    </AppShell>
  );
}

/**
 * The Sandbox/Live switch (ADM-06, ADR-019 Decision 11): on a live realm with a paired sandbox, or
 * on the sandbox, two links that open the current section for each realm of the pair, the one the
 * pages act on marked current, and "Promote to live", which opens the review of the sandbox's
 * promotion into the live realm (#707). Nothing for a realm with no pair the admin may pick.
 */
function EnvironmentSwitch({
  view,
  current,
}: {
  readonly view: ConsoleView;
  readonly current: ConsoleSection | undefined;
}) {
  const { t } = useTranslator();
  const pair = environmentPairOf(view);
  if (pair === null) return null;
  const path = SECTIONS.find((section) => section.id === current)?.path ?? '/';
  const hrefOf = (realmId: string) =>
    realmId === view.realm.id
      ? path
      : `${path}?${new URLSearchParams({ realm: realmId }).toString()}`;
  const tab = (on: boolean) =>
    `inline-flex min-h-10 items-center px-3 text-sm font-medium ${
      on
        ? 'bg-primary text-primary-foreground'
        : 'text-foreground hover:bg-muted'
    }`;
  return (
    <nav
      aria-label={t('admin.environment-switch.label')}
      data-environment-switch={pair.current}
      className="flex flex-wrap items-center gap-2"
    >
      <ul className="rounded-control border-border flex overflow-hidden border">
        <li>
          <a
            href={hrefOf(pair.live.id)}
            aria-current={pair.current === 'live' ? 'true' : undefined}
            className={tab(pair.current === 'live')}
          >
            {t('admin.environment-switch.live')}
          </a>
        </li>
        <li>
          <a
            href={hrefOf(pair.sandbox.id)}
            aria-current={pair.current === 'sandbox' ? 'true' : undefined}
            className={tab(pair.current === 'sandbox')}
          >
            {t('admin.environment-switch.sandbox')}
          </a>
        </li>
      </ul>
      <a
        href={promotionHref(pair.live.id)}
        className={buttonVariants({ variant: 'outline', size: 'sm' })}
      >
        {t('admin.environment-switch.promote')}
      </a>
    </nav>
  );
}

/** The operator-realm admin's realm selector: a `GET` form, so it works without JavaScript. */
function RealmSelector({ view }: { readonly view: ConsoleView }) {
  const { t } = useTranslator();
  const id = useId();
  return (
    <form method="get" className="flex flex-wrap items-center gap-2">
      <label htmlFor={id} className="text-body text-sm font-medium">
        {t('admin.shell.realm-label')}
      </label>
      <select
        id={id}
        name="realm"
        defaultValue={view.selected.id}
        className="rounded-control border-input bg-background text-foreground min-h-10 border px-2 text-sm"
      >
        {view.realms.map((realm) => (
          <option key={realm.id} value={realm.id}>
            {realm.name}
          </option>
        ))}
      </select>
      <Button type="submit" variant="outline" size="sm">
        {t('admin.shell.realm-switch')}
      </Button>
    </form>
  );
}

/** Who is signed in, and the sign-out form: a `POST` with the session's check value. */
function SignOut({ view }: { readonly view: ConsoleView }) {
  const { t } = useTranslator();
  return (
    <form
      method="post"
      action="/auth/logout"
      className="flex flex-wrap items-center gap-2"
    >
      {view.displayName === null ? null : (
        <Text as="span" className="text-body text-sm">
          {t('admin.shell.signed-in-as', { admin: view.displayName })}
        </Text>
      )}
      <input type="hidden" name="csrf" value={view.csrf} />
      <Button type="submit" variant="ghost" size="sm">
        {t('admin.shell.sign-out')}
      </Button>
    </form>
  );
}

/**
 * A page's title: the page, then the console. A page with tabs that each load
 * it again names the tab first, so no two of its tabs share a title (WCAG 2.2,
 * 2.4.2 Page Titled).
 */
export function pageTitle(
  translator: Translator,
  page: string,
  tab?: string
): string {
  return translator.t('admin.page-title', {
    page:
      tab === undefined ? page : translator.t('admin.tab-title', { tab, page }),
    console: translator.t('admin.name'),
  });
}

/** What a route's `head` sees of each matched route. */
interface HeadMatch {
  readonly routeId: string;
  readonly loaderData?: unknown;
}

/**
 * The translator of a route's `head`, which renders outside the page's
 * components: the locale the root route loaded for the request
 * (`server/pages.ts`), English while it has loaded none.
 */
export function headTranslator(matches: readonly HeadMatch[]): Translator {
  const root = matches.find(
    (match) => match.routeId === rootRouteId
  )?.loaderData;
  const locale = (root as { readonly locale?: unknown } | undefined)?.locale;
  return translatorFor(typeof locale === 'string' ? locale : SOURCE_LOCALE);
}
