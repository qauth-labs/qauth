import { type AnchorHTMLAttributes, forwardRef } from 'react';

import { cn } from '../lib/utils';

export interface LinkProps extends AnchorHTMLAttributes<HTMLAnchorElement> {
  /** Where it goes. A link always has one; without it, use a {@link Button}. */
  href: string;
}

/**
 * A native `<a href>` in the primary text colour, underlined so it does not rely on colour alone
 * (WCAG 1.4.1). A link that opens a new tab (`target="_blank"`) gets
 * `rel="noopener noreferrer"` unless it sets its own `rel`.
 *
 * **Role:** `link`; its name is its text.
 *
 * **Keyboard:** Tab reaches it; Enter follows it.
 *
 * **States:** default; focus (the focus ring of base.css). A link has no disabled, invalid or
 * loading state: remove it, or use a button.
 */
export const Link = forwardRef<HTMLAnchorElement, LinkProps>(
  ({ className, target, rel, children, ...props }, ref) => {
    return (
      <a
        ref={ref}
        target={target}
        rel={rel ?? (target === '_blank' ? 'noopener noreferrer' : undefined)}
        className={cn(
          'text-primary-text decoration-primary-text/50 hover:decoration-primary-text underline underline-offset-4',
          'ease-standard transition-colors duration-(--duration-fast)',
          className
        )}
        {...props}
      >
        {children}
      </a>
    );
  }
);
Link.displayName = 'Link';
