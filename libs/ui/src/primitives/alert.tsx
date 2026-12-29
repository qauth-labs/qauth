import { cva } from 'class-variance-authority';
import { forwardRef, type HTMLAttributes, type ReactNode } from 'react';

import { cn } from '../lib/utils';

export type AlertVariant = 'info' | 'success' | 'warning' | 'error';

export interface AlertProps extends Omit<
  HTMLAttributes<HTMLDivElement>,
  'title'
> {
  /** What the message is. It sets the colours and the role (see {@link Alert}). Default `info`. */
  variant?: AlertVariant;
  /** A short first line in bold, before the message. */
  title?: ReactNode;
}

const alertVariants = cva(
  'rounded-control flex flex-col gap-1 border px-3 py-2 text-sm',
  {
    variants: {
      variant: {
        info: 'border-border bg-muted text-foreground',
        success: 'border-success/40 bg-success-surface text-success',
        warning: 'border-warning/40 bg-warning-surface text-warning',
        error: 'border-destructive/30 bg-destructive-surface text-destructive',
      },
    },
    defaultVariants: { variant: 'info' },
  }
);

/**
 * The role of each variant. A warning or an error interrupts (`alert`, read at once); news and a
 * success wait for a pause (`status`). A role names a live region, so a message put on the page
 * after it loads is read out; one that was there from the start is read with the page.
 */
const ROLES: Record<AlertVariant, 'alert' | 'status'> = {
  info: 'status',
  success: 'status',
  warning: 'alert',
  error: 'alert',
};

/**
 * A message on the page: info, success, warning or error. It is also the design system's toast
 * until React Aria's toast is stable (ADR-020 §6): put it where the message belongs, or in a
 * region at the top of the page.
 *
 * **Role:** `status` for `info` and `success`, `alert` for `warning` and `error`. A `role` prop
 * replaces it.
 *
 * **Keyboard:** none; it holds no control of its own.
 *
 * **States:** default only. An alert is not focusable, has no disabled or invalid state, and is not
 * a loading indicator.
 */
export const Alert = forwardRef<HTMLDivElement, AlertProps>(
  ({ variant = 'info', title, className, children, ...props }, ref) => {
    return (
      <div
        ref={ref}
        role={ROLES[variant]}
        data-variant={variant}
        className={cn(alertVariants({ variant }), className)}
        {...props}
      >
        {title ? <p className="font-semibold">{title}</p> : null}
        {children}
      </div>
    );
  }
);
Alert.displayName = 'Alert';
