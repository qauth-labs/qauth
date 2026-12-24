import { SwitchButton, SwitchField } from 'react-aria-components';

import { cn } from '../lib/utils';
import { FieldMessages } from './field-messages';
import { toggleFieldProps, type ToggleProps } from './toggle';

export type SwitchProps = ToggleProps;

/**
 * An on/off switch on React Aria Components (ADR-020 §6): a real `<input type="checkbox"
 * role="switch">`, so it posts with its form and turns from its label with JavaScript off. Like
 * the checkbox, the input is hidden by the stylesheet's `sr-only` rule, and the track and thumb
 * draw the input's own `:checked`, `:focus-visible`, `:disabled` and `aria-invalid`. The thumb
 * moves, so the state never rests on colour alone.
 *
 * Use it for a setting that takes effect at once; in a form that is submitted, prefer a
 * {@link Checkbox}.
 *
 * **Role:** `switch`, named by its label.
 *
 * **Keyboard:** Tab reaches it; Space turns it on or off.
 *
 * **States:** default (off, on); focus (a ring around the track); disabled; invalid (a red edge
 * and the error). It has no loading state.
 */
export function Switch(props: SwitchProps) {
  return (
    <SwitchField
      {...toggleFieldProps(props)}
      data-qauth-control="switch"
      className={cn('flex flex-col gap-1', props.className)}
    >
      <SwitchButton className="group/toggle text-foreground relative inline-flex w-fit cursor-pointer items-center gap-2 text-sm has-[:disabled]:cursor-not-allowed has-[:disabled]:opacity-50">
        <span
          aria-hidden="true"
          data-slot="indicator"
          className={cn(
            'rounded-control border-input bg-muted inline-flex h-5 w-9 shrink-0 items-center border p-0.5',
            'ease-standard transition-colors duration-(--duration-fast)',
            'group-has-[:checked]/toggle:border-primary group-has-[:checked]/toggle:bg-primary',
            'group-has-[[aria-invalid=true]]/toggle:border-destructive',
            'group-has-[:focus-visible]/toggle:outline-ring group-has-[:focus-visible]/toggle:outline-(length:--focus-ring-width) group-has-[:focus-visible]/toggle:outline-offset-(--focus-ring-offset)',
            'group-has-[[aria-invalid=true]:focus-visible]/toggle:outline-destructive'
          )}
        >
          <span
            className={cn(
              'rounded-control bg-muted-foreground size-3.5',
              'ease-standard transition-transform duration-(--duration-fast)',
              'group-has-[:checked]/toggle:bg-primary-foreground group-has-[:checked]/toggle:translate-x-4',
              // A translation is physical, and the thumb starts at the right in a right-to-left page.
              'rtl:group-has-[:checked]/toggle:-translate-x-4'
            )}
          />
        </span>
        <span>{props.children}</span>
      </SwitchButton>
      <FieldMessages description={props.description} error={props.error} />
    </SwitchField>
  );
}
