import { forwardRef, type HTMLAttributes, type ReactNode } from 'react';

import { useTranslator } from '../i18n/context';
import { cn } from '../lib/utils';

/**
 * Which screen the shell is laid out for first (ADR-020 §5, criterion 7). `phone-first` is one
 * column at most `max-w-2xl` wide, as the account console is. `desktop-first` puts the
 * navigation in a column beside the content from the `lg` breakpoint, as the admin console does,
 * and stacks it above the content below that, so the page still works on a 360 px phone.
 */
export type AppShellLayout = 'phone-first' | 'desktop-first';

export interface AppShellProps extends HTMLAttributes<HTMLDivElement> {
  /** The start of the header: the app's name, or the realm's logo. The header is the banner. */
  header: ReactNode;
  /** The end of the header: an account menu, a sign-out button. */
  headerActions?: ReactNode;
  /**
   * The app's navigation: a list (`ul`) of links, the current page's with
   * `aria-current="page"`. It is rendered in a `nav` named by `navigationLabel`. Leave it out
   * where there is nothing to offer, such as a signed-out page: no empty `nav` is rendered.
   */
  navigation?: ReactNode;
  /** The name of the navigation landmark. Default `ui.app-shell.navigation-label` ("Main"). */
  navigationLabel?: string;
  /** Below the content: links to the terms, the version. Rendered in a `footer`. */
  footer?: ReactNode;
  /** Default `phone-first`. */
  layout?: AppShellLayout;
  /** The text of the skip link. Default `ui.app-shell.skip-link` ("Skip to content"). */
  skipLinkLabel?: string;
  /**
   * The `id` of the content area, which the skip link leads to. Default `main-content`. Two
   * shells on one page (a gallery) each need their own.
   */
  mainId?: string;
}

/**
 * The navigation's list: its items wrap in rows on a phone, each link a target of at least 40 px
 * (WCAG 2.5.8 asks for 24), and the current page's link is set in bold, not by colour alone.
 */
const NAVIGATION_LIST =
  '[&_ul]:flex [&_ul]:flex-wrap [&_ul]:gap-x-5 [&_ul]:gap-y-1 [&_a]:inline-flex [&_a]:min-h-10 [&_a]:items-center [&_a]:text-sm [&_[aria-current=page]]:font-semibold';

/**
 * The page around a console's screens: a skip link, a header, the navigation, the content and a
 * footer, each in its landmark. The content is the `main` landmark and the skip link's target, so
 * Tab from the top of the page reaches the skip link first and Enter moves past the header and
 * the navigation. Everything renders on the server and works without JavaScript. For a single
 * screen with no navigation, such as a ceremony page, use {@link PageShell}.
 *
 * **Role:** `banner` (the header), `navigation` (named by `navigationLabel`), `main` and
 * `contentinfo` (the footer). The skip link is a `link`.
 *
 * **Keyboard:** the skip link is the first stop of Tab; it is clipped out of sight until it has
 * focus, and Enter on it moves focus to the content. Nothing else of its own.
 *
 * **States:** default only.
 */
export const AppShell = forwardRef<HTMLDivElement, AppShellProps>(
  (
    {
      header,
      headerActions,
      navigation,
      navigationLabel,
      footer,
      layout = 'phone-first',
      skipLinkLabel,
      mainId = 'main-content',
      className,
      children,
      ...props
    },
    ref
  ) => {
    const { t } = useTranslator();
    const phoneFirst = layout === 'phone-first';
    const withNavigation = navigation !== undefined && navigation !== null;
    // The width of the header, the navigation row and the content on a phone-first shell.
    const column = 'mx-auto w-full max-w-2xl';

    const main = (
      <main
        id={mainId}
        // Focusable by script and by the skip link only, so the skip link moves focus here.
        tabIndex={-1}
        className={cn(
          'flex min-w-0 flex-1 flex-col gap-6 px-4 py-6 focus:outline-none',
          phoneFirst ? `${column} sm:py-8` : 'lg:px-8 lg:py-8'
        )}
      >
        {children}
      </main>
    );

    const nav = withNavigation ? (
      <nav
        aria-label={navigationLabel ?? t('ui.app-shell.navigation-label')}
        className={cn(
          'border-border border-b',
          NAVIGATION_LIST,
          !phoneFirst &&
            'px-4 py-2 lg:border-e lg:border-b-0 lg:px-6 lg:py-6 lg:[&_ul]:flex-col lg:[&_ul]:gap-1'
        )}
      >
        {phoneFirst ? (
          <div className={cn(column, 'px-4 py-2')}>{navigation}</div>
        ) : (
          navigation
        )}
      </nav>
    ) : null;

    return (
      <div
        ref={ref}
        data-layout={layout}
        className={cn(
          'bg-background text-foreground relative flex min-h-dvh flex-col',
          className
        )}
        {...props}
      >
        <a
          href={`#${mainId}`}
          className={cn(
            'bg-background text-primary-text border-border absolute top-2 inset-s-2 z-50 border px-4 py-2 text-sm font-medium underline underline-offset-4',
            // Clipped to nothing until it has focus, where it stands: a screen reader still reads
            // it, a pointer cannot hit it, and it shows the moment Tab reaches it.
            '[clip-path:inset(50%)] focus:[clip-path:none]'
          )}
        >
          {skipLinkLabel ?? t('ui.app-shell.skip-link')}
        </a>
        <header className="border-border border-b">
          <div
            className={cn(
              'flex flex-wrap items-center justify-between gap-x-6 gap-y-2 px-4 py-3',
              phoneFirst ? column : 'w-full lg:px-6'
            )}
          >
            <div className="min-w-0">{header}</div>
            {headerActions === undefined || headerActions === null ? null : (
              <div className="flex min-w-0 flex-wrap items-center gap-3">
                {headerActions}
              </div>
            )}
          </div>
        </header>
        {phoneFirst ? (
          <>
            {nav}
            {main}
          </>
        ) : (
          <div
            className={cn(
              'flex flex-1 flex-col',
              withNavigation &&
                'lg:grid lg:grid-cols-[minmax(12rem,16rem)_minmax(0,1fr)]'
            )}
          >
            {nav}
            {main}
          </div>
        )}
        {footer === undefined || footer === null ? null : (
          <footer
            className={cn(
              'text-muted-foreground border-border border-t px-4 py-4 text-sm',
              phoneFirst ? column : 'w-full lg:px-6'
            )}
          >
            {footer}
          </footer>
        )}
      </div>
    );
  }
);
AppShell.displayName = 'AppShell';
