import { cva } from 'class-variance-authority';
import { forwardRef, type HTMLAttributes } from 'react';

import { cn } from '../lib/utils';

export type HeadingLevel = 1 | 2 | 3 | 4 | 5 | 6;

export interface HeadingProps extends HTMLAttributes<HTMLHeadingElement> {
  /** The heading's rank: it picks the element (`h1`…`h6`) and the size. */
  level: HeadingLevel;
}

/** Page and section headings (1–3) use the display serif; the smaller ranks the interface font. */
const headingVariants = cva('text-foreground', {
  variants: {
    level: {
      1: 'font-display font-regular text-4xl leading-tight',
      2: 'font-display font-regular text-3xl leading-tight',
      3: 'font-display font-regular text-2xl leading-snug',
      4: 'font-sans text-lg leading-snug font-semibold',
      5: 'font-sans text-base leading-snug font-semibold',
      6: 'font-sans text-sm leading-snug font-semibold',
    },
  },
});

/**
 * A heading of the given rank. Pick the rank from the page's outline, never for its size.
 *
 * **Role:** `heading`, with `aria-level` from the element.
 *
 * **Keyboard:** none; a heading is not focusable.
 *
 * **States:** default only.
 */
export const Heading = forwardRef<HTMLHeadingElement, HeadingProps>(
  ({ level, className, ...props }, ref) => {
    const Element = `h${level}` as const;
    return (
      <Element
        ref={ref}
        className={cn(headingVariants({ level }), className)}
        {...props}
      />
    );
  }
);
Heading.displayName = 'Heading';
