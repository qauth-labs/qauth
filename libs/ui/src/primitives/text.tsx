import { cva } from 'class-variance-authority';
import { forwardRef, type HTMLAttributes } from 'react';

import { cn } from '../lib/utils';

export interface TextProps extends HTMLAttributes<HTMLElement> {
  /** The element: a paragraph (default), or a `span` or `div` inside other content. */
  as?: 'p' | 'span' | 'div';
  /** `default` is the body text colour; `muted` is for secondary text. Both meet 4.5:1. */
  tone?: 'default' | 'muted';
  /** `base` (default) or `sm`. */
  size?: 'base' | 'sm';
}

const textVariants = cva('', {
  variants: {
    tone: { default: 'text-body', muted: 'text-muted-foreground' },
    size: { base: 'text-base leading-relaxed', sm: 'text-sm leading-normal' },
  },
  defaultVariants: { tone: 'default', size: 'base' },
});

/**
 * Body text.
 *
 * **Role:** that of its element (a paragraph by default).
 *
 * **Keyboard:** none; text is not focusable.
 *
 * **States:** default only.
 */
export const Text = forwardRef<HTMLElement, TextProps>(
  ({ as: Element = 'p', tone, size, className, ...props }, ref) => {
    return (
      <Element
        // One ref type for three elements: each is an HTMLElement.
        ref={
          ref as React.Ref<
            HTMLParagraphElement & HTMLSpanElement & HTMLDivElement
          >
        }
        className={cn(textVariants({ tone, size }), className)}
        {...props}
      />
    );
  }
);
Text.displayName = 'Text';
