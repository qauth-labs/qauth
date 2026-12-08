import { cva } from 'class-variance-authority';

import { cn } from '../lib/utils';

/** A native button's props, `ref` included (React 19 passes it as a prop). */
export type ButtonProps = React.ComponentProps<'button'> & {
  variant?: 'default' | 'secondary' | 'outline' | 'ghost' | 'destructive' | 'link';
  size?: 'default' | 'sm' | 'lg';
  /**
   * An action is running: the button shows a spinner and says it is busy (`aria-busy`). It stays
   * in the tab order, so focus is not lost while the action runs, but it is marked
   * `aria-disabled` and a click does nothing (a submit button does not submit).
   */
  loading?: boolean;
};

/**
 * The design system's button: square, flat, with the focus ring outside the edge. Every variant's
 * text meets 4.5:1 on its fill in light and dark (see the contrast rules in `tokens.json`).
 */
export const buttonVariants = cva(
  [
    'rounded-control inline-flex shrink-0 cursor-pointer items-center justify-center gap-1.5 border border-transparent font-medium whitespace-nowrap select-none',
    'ease-standard transition-colors duration-(--duration-fast)',
    // No outline-none: base.css draws the focus ring as an outline from the focus tokens, which,
    // unlike a box-shadow ring, still shows in forced-colors (high contrast) mode.
    'disabled:pointer-events-none disabled:opacity-50',
    'aria-busy:cursor-progress',
    "[&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4",
  ],
  {
    variants: {
      variant: {
        default: 'bg-primary text-primary-foreground hover:bg-primary-hover',
        secondary: 'bg-secondary text-secondary-foreground hover:bg-accent',
        outline: 'border-input bg-background text-foreground hover:bg-muted',
        ghost: 'text-foreground hover:bg-accent hover:text-accent-foreground',
        destructive:
          'bg-destructive-surface text-destructive border-destructive/30 hover:border-destructive',
        link: 'text-primary-text underline-offset-4 hover:underline',
      },
      size: {
        default: 'h-9 px-4 text-sm',
        sm: 'h-8 px-3 text-xs',
        lg: 'h-10 px-5 text-sm',
      },
    },
    // A link-styled button keeps the text's own height and no side padding, at any size.
    compoundVariants: [{ variant: 'link', className: 'h-auto px-0' }],
    defaultVariants: {
      variant: 'default',
      size: 'default',
    },
  }
);

/** The spinner of a loading button. It turns only when the user has not asked for less motion. */
function Spinner() {
  return (
    <svg aria-hidden="true" viewBox="0 0 16 16" fill="none" className="motion-safe:animate-spin">
      <circle cx="8" cy="8" r="6" stroke="currentColor" strokeOpacity="0.3" strokeWidth="2" />
      <path d="M14 8a6 6 0 0 0-6-6" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />
    </svg>
  );
}

/**
 * A native `<button>`.
 *
 * **Keyboard:** Tab reaches it; Enter and Space activate it.
 *
 * **States:** default; focus (the focus ring of base.css); disabled (`disabled`: out of the tab
 * order, dimmed); loading (`loading`: see {@link ButtonProps.loading}). A button has no invalid
 * state.
 */
export const Button = ({
  children,
  variant = 'default',
  size = 'default',
  className,
  loading = false,
  onClick,
  ...rest
}: ButtonProps) => {
  return (
    <button
      {...rest}
      {...(loading && { 'aria-busy': true, 'aria-disabled': true, 'data-loading': '' })}
      onClick={loading ? (event) => event.preventDefault() : onClick}
      className={cn(buttonVariants({ variant, size }), className)}
    >
      {loading ? <Spinner /> : null}
      {children}
    </button>
  );
};
