import { forwardRef, type HTMLAttributes } from 'react';

import { cn } from '../lib/utils';

export type VisuallyHiddenProps = HTMLAttributes<HTMLSpanElement>;

/**
 * Text for screen readers only: Tailwind's `sr-only` rule, from the stylesheet. It never uses an
 * inline `style`, which the proxy's policy refuses (ADR-019 Decision 5).
 *
 * **Role:** none of its own; its text joins the accessible name or the text around it.
 *
 * **Keyboard:** none.
 *
 * **States:** default only.
 */
export const VisuallyHidden = forwardRef<HTMLSpanElement, VisuallyHiddenProps>(
  ({ className, ...props }, ref) => {
    return <span ref={ref} className={cn('sr-only', className)} {...props} />;
  }
);
VisuallyHidden.displayName = 'VisuallyHidden';
