import { AppShell, Button, Text } from '@qauth-labs/ui';
import {
  SOURCE_LOCALE,
  type Translator,
  translatorFor,
  useTranslator,
} from '@qauth-labs/ui/i18n';
import { rootRouteId } from '@tanstack/react-router';
import type { ReactNode } from 'react';

import type { ConsoleView } from '../server/console-data';
import type { RootData } from '../server/pages';
import { ThemeSwitch } from './theme-switch';

/** The console's sections, in the navigation's order. */
export type ConsoleSection =
  | 'overview'
  | 'profile'
  | 'security'
  | 'sessions'
  | 'security-log'
  | 'connected-apps';

/** Each section's page. The Authority Tree section joins them in its beta (ADR-020 §1). */
export const SECTIONS: ReadonlyArray<{
  readonly id: ConsoleSection;
  readonly path: string;
}> = [
  { id: 'overview', path: '/' },
  { id: 'profile', path: '/profile' },
  { id: 'security', path: '/security' },
  { id: 'sessions', path: '/sessions' },
  { id: 'security-log', path: '/security-log' },
  { id: 'connected-apps', path: '/connected-apps' },
];

/** The section a path shows, if any: its own page, or a page under it (`/security/passkeys`). */
export function sectionOf(pathname: string): ConsoleSection | undefined {
  return SECTIONS.find(
    (section) =>
      section.path === pathname ||
      (section.path !== '/' && pathname.startsWith(`${section.path}/`))
  )?.id;
}

/** A section's name, in the navigation and as its page's heading. */
export function sectionName(
  t: Translator['t'],
  section: ConsoleSection
): string {
  switch (section) {
    case 'overview':
      return t('account.nav.overview');
    case 'profile':
      return t('account.nav.profile');
    case 'security':
      return t('account.nav.security');
    case 'sessions':
      return t('account.nav.sessions');
    case 'security-log':
      return t('account.nav.security-log');
    case 'connected-apps':
      return t('account.nav.connected-apps');
  }
}

/**
 * The account console's page: `libs/ui`'s `AppShell`, phone first (ADR-020
 * §5, criterion 7): one column, the navigation's links wrapping in rows
 * above the content, each a 40 px target.
 *
 * Signed in (`view`), it carries:
 * - the navigation by section, each a link that loads the whole page (the
 *   console's pages load on the server: `server/console-data.ts`), the
 *   current one marked `aria-current="page"`;
 * - the slot of the Authority Tree section, which `authorityTree` fills in
 *   its beta: an item of the same list;
 * - who is signed in, and the sign-out form, with the session's check value.
 *
 * Every page, signed in or not, carries the dark mode switch
 * (`theme-switch.tsx`), which only JavaScript shows. Every other control is a
 * native link or a button inside a form: the shell works by keyboard alone and
 * without JavaScript.
 */
export function ConsoleShell({
  children,
  view,
  current,
  authorityTree,
}: {
  readonly children: ReactNode;
  readonly view?: ConsoleView;
  readonly current?: ConsoleSection;
  /** The Authority Tree section's item of the navigation (`<li>`), once it ships. */
  readonly authorityTree?: ReactNode;
}) {
  const { t } = useTranslator();
  // The console's name, in its header and its page titles.
  const name = t('account.name');
  return (
    <AppShell
      layout="phone-first"
      header={
        <Text as="span" className="text-foreground font-semibold">
          {name}
        </Text>
      }
      headerActions={
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <ThemeSwitch />
          {view === undefined ? null : <SignOut view={view} />}
        </div>
      }
      navigationLabel={name}
      navigation={
        view === undefined ? undefined : (
          <ul>
            {SECTIONS.map((section) => (
              <li key={section.id}>
                <a
                  href={section.path}
                  aria-current={section.id === current ? 'page' : undefined}
                >
                  {sectionName(t, section.id)}
                </a>
              </li>
            ))}
            {/* The Authority Tree section (ADR-014, ADR-019 Decision 5) goes here in its beta. */}
            {authorityTree === undefined ? null : (
              <li data-slot="authority-tree">{authorityTree}</li>
            )}
          </ul>
        )
      }
    >
      {children}
    </AppShell>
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
          {t('account.shell.signed-in-as', { person: view.displayName })}
        </Text>
      )}
      <input type="hidden" name="csrf" value={view.csrf} />
      <Button type="submit" variant="outline" size="sm">
        {t('account.shell.sign-out')}
      </Button>
    </form>
  );
}

/** A page's title: the page, then the console. */
export function pageTitle(translator: Translator, page: string): string {
  return translator.t('account.page-title', {
    page,
    console: translator.t('account.name'),
  });
}

/** What a route's `head` sees of each matched route. */
interface HeadMatch {
  readonly routeId: string;
  readonly loaderData?: unknown;
}

/**
 * The translator of a route's `head`, which renders outside the page's
 * components: the locale and the realm's texts the root route loaded for the
 * request (`server/pages.ts`), QAuth's English while it has loaded none.
 */
export function headTranslator(matches: readonly HeadMatch[]): Translator {
  const root = matches.find(
    (match) => match.routeId === rootRouteId
  )?.loaderData;
  const { locale, overrides } = (root ?? {}) as Partial<RootData>;
  return translatorFor(
    typeof locale === 'string' ? locale : SOURCE_LOCALE,
    overrides
  );
}
