import { CheckboxButton, CheckboxField } from 'react-aria-components';

import { cn } from '../lib/utils';
import { FieldMessages } from './field-messages';
import { toggleFieldProps, type ToggleProps } from './toggle';

export type CheckboxProps = ToggleProps;

/**
 * A checkbox on React Aria Components (ADR-020 §6). It renders a real `<input type="checkbox">`,
 * so it posts with its form, and ticks from its label, with JavaScript off. The stylesheet
 * (`interactive.css`) lays the input over the whole label, unseen but never by `display: none`,
 * so a click on the label or on the input itself reaches the input. The box draws its state from
 * the input's own `:checked`, `:focus-visible`, `:disabled` and `aria-invalid`, never from a data
 * attribute JavaScript sets.
 *
 * **Role:** `checkbox`, named by its label; the description and the error are its description.
 *
 * **Keyboard:** Tab reaches it; Space turns it on or off.
 *
 * **States:** default (off, on); focus (a ring around the box); disabled (`disabled`: out of the
 * tab order, dimmed); invalid (`invalid` or `error`: a red edge and the error). It has no
 * loading state.
 */
export function Checkbox(props: CheckboxProps) {
  return (
    <CheckboxField
      {...toggleFieldProps(props)}
      data-qauth-control="checkbox"
      className={cn('flex flex-col gap-1', props.className)}
    >
      <CheckboxButton className="group/toggle text-foreground inline-flex w-fit cursor-pointer items-start gap-2 text-sm has-[:disabled]:cursor-not-allowed has-[:disabled]:opacity-50">
        <span
          aria-hidden="true"
          data-slot="indicator"
          className={cn(
            'rounded-control border-input bg-background text-primary-foreground mt-0.5 inline-flex size-4 shrink-0 items-center justify-center border',
            'ease-standard transition-colors duration-(--duration-fast)',
            'group-has-[:checked]/toggle:border-primary group-has-[:checked]/toggle:bg-primary',
            'group-has-[[aria-invalid=true]]/toggle:border-destructive',
            'group-has-[:focus-visible]/toggle:outline-ring group-has-[:focus-visible]/toggle:outline-(length:--focus-ring-width) group-has-[:focus-visible]/toggle:outline-offset-(--focus-ring-offset)',
            'group-has-[[aria-invalid=true]:focus-visible]/toggle:outline-destructive'
          )}
        >
          <svg
            viewBox="0 0 16 16"
            fill="none"
            className="hidden size-3 group-has-[:checked]/toggle:block"
            aria-hidden="true"
          >
            <path d="M3 8.5l3 3 7-7" stroke="currentColor" strokeWidth="2" />
          </svg>
        </span>
        <span>{props.children}</span>
      </CheckboxButton>
      <FieldMessages description={props.description} error={props.error} />
    </CheckboxField>
  );
}
