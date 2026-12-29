import { forwardRef, type HTMLAttributes, type ReactNode } from 'react';

import { cn } from '../lib/utils';

export interface PageShellProps extends HTMLAttributes<HTMLDivElement> {
  /** Above the content: the realm's logo or name. Rendered in a `header`. */
  header?: ReactNode;
  /** Below the content: links to the terms, a language switch. Rendered in a `footer`. */
  footer?: ReactNode;
}

/**
 * The page around a screen, phone first (ADR-020 §5, criterion 7): one column, the full width
 * of a phone with a margin, and at most `max-w-md` wide and centred on a larger screen. The
 * content is the page's `main` landmark.
 *
 * **Role:** `main` holds the content; `header` and `footer` are the banner and content info.
 *
 * **Keyboard:** none of its own.
 *
 * **States:** default only.
 */
export const PageShell = forwardRef<HTMLDivElement, PageShellProps>(
  ({ header, footer, className, children, ...props }, ref) => {
    return (
      <div
        ref={ref}
        className={cn(
          'bg-background text-foreground flex min-h-dvh flex-col',
          className
        )}
        {...props}
      >
        {header ? (
          <header className="mx-auto w-full max-w-md px-4 pt-6">
            {header}
          </header>
        ) : null}
        <main className="mx-auto flex w-full max-w-md flex-1 flex-col gap-6 px-4 py-8 sm:py-12">
          {children}
        </main>
        {footer ? (
          <footer className="text-muted-foreground mx-auto w-full max-w-md px-4 pb-6 text-sm">
            {footer}
          </footer>
        ) : null}
      </div>
    );
  }
);
PageShell.displayName = 'PageShell';
