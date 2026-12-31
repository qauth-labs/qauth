import type { ReactNode } from 'react';

/** The props every on/off control shares (`Checkbox`, `Switch`). */
export interface ToggleProps {
  /** The label, beside the control. The input lies over it: a link goes in the `description`. */
  children: ReactNode;
  /** The field's name in the submitted form. */
  name?: string;
  /** The value submitted when it is on. Default `on`, as the browser's. */
  value?: string;
  /** Whether it is on (controlled). */
  checked?: boolean;
  /** Whether it starts on (uncontrolled). It is rendered into the HTML, so it shows without JS. */
  defaultChecked?: boolean;
  /** Called with the new state when the user turns it on or off. */
  onChange?: (checked: boolean) => void;
  /** Turns it off for input and dims it. */
  disabled?: boolean;
  /** Marks it required (`aria-required`); the server checks it. */
  required?: boolean;
  /** Marks it invalid without a message. An `error` marks it invalid too. */
  invalid?: boolean;
  /** The error, under the control and linked to it. */
  error?: string;
  /** Help under the control, linked to it. */
  description?: ReactNode;
  /** The id of the real input. */
  id?: string;
  /** Focus it when it mounts. */
  autoFocus?: boolean;
  /** Classes for the field's outer element. */
  className?: string;
}

/**
 * The props React Aria's toggles take, from ours. Validation is `aria`: an invalid control is
 * marked and described, and the browser never blocks a submit, so the server stays the judge.
 */
export function toggleFieldProps(props: ToggleProps) {
  return {
    name: props.name,
    value: props.value,
    isSelected: props.checked,
    defaultSelected: props.defaultChecked,
    onChange: props.onChange,
    isDisabled: props.disabled,
    isRequired: props.required,
    isInvalid: props.invalid || Boolean(props.error),
    validationBehavior: 'aria' as const,
    id: props.id,
    autoFocus: props.autoFocus,
  };
}
