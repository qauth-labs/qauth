import type { ReactNode } from 'react';
import {
  Button as AriaButton,
  Label as AriaLabel,
  ListBox,
  ListBoxItem,
  Popover,
  Select as AriaSelect,
  SelectValue,
} from 'react-aria-components';

import { cn } from '../lib/utils';
import { FieldMessages } from './field-messages';

export interface SelectOption {
  /** The value the form submits and `onChange` reports. */
  value: string;
  /** The text shown. */
  label: string;
  /** Shown, but cannot be chosen. */
  disabled?: boolean;
}

export interface SelectProps {
  /** The visible label. */
  label: string;
  /** The choices, in order. */
  options: readonly SelectOption[];
  /** The field's name in the submitted form. */
  name?: string;
  /** The chosen value (controlled); `null` for none. */
  value?: string | null;
  /** The value chosen at first (uncontrolled). It is rendered into the HTML. */
  defaultValue?: string | null;
  /** Called with the new value when the user picks one. */
  onChange?: (value: string | null) => void;
  /** Shown while nothing is chosen. Default "Select an item", localized by React Aria. */
  placeholder?: string;
  /** Turns it off for input and dims it. */
  disabled?: boolean;
  /** Marks it required (`aria-required`); the server checks it. */
  required?: boolean;
  /** Marks it invalid without a message. An `error` marks it invalid too. */
  invalid?: boolean;
  /** The error, under the field and linked to it. */
  error?: string;
  /** Help under the field, linked to it. */
  description?: ReactNode;
  /** Focus the trigger when it mounts. */
  autoFocus?: boolean;
  /** Classes for the field's outer element. */
  className?: string;
}

/**
 * A select on React Aria Components (ADR-020 §6): a button that opens a list box. The label, the
 * chosen value, the help and the error render on the server. React Aria also writes a hidden
 * native `<select>` that holds the value for the form; the stylesheet hides it (`sr-only`), as the
 * policy refuses the library's inline style. The list opens only with JavaScript, so a page that
 * never hydrates (the ceremony app) uses a native `<select>` instead (ADR-020 §6, spike result).
 *
 * **Role:** a `button` with `aria-haspopup="listbox"`, named by the label and its value; the open
 * list is a `listbox` of `option`s.
 *
 * **Keyboard:** Tab reaches the button; Enter, Space or the arrows open the list; the arrows move,
 * typing a letter jumps to an option, Enter picks it, Escape closes the list.
 *
 * **States:** default (empty with the placeholder, or with a value); focus (the focus ring on the
 * button); disabled; invalid (a red edge and the error). It has no loading state.
 */
export function Select({
  label,
  options,
  name,
  value,
  defaultValue,
  onChange,
  placeholder,
  disabled,
  required,
  invalid,
  error,
  description,
  autoFocus,
  className,
}: SelectProps) {
  return (
    <AriaSelect
      name={name}
      value={value}
      defaultValue={defaultValue}
      onChange={
        onChange
          ? (key) => onChange(key === null ? null : String(key))
          : undefined
      }
      placeholder={placeholder}
      isDisabled={disabled}
      isRequired={required}
      isInvalid={invalid || Boolean(error)}
      validationBehavior="aria"
      // oxlint-disable-next-line jsx-a11y/no-autofocus -- passes on the caller's own `autoFocus`; the select sets none itself
      autoFocus={autoFocus}
      disabledKeys={options
        .filter((option) => option.disabled)
        .map((option) => option.value)}
      data-qauth-control="select"
      className={cn('group/select flex flex-col gap-1.5', className)}
    >
      <AriaLabel className="text-foreground text-sm leading-none font-medium group-data-[disabled]/select:opacity-70">
        {label}
      </AriaLabel>
      <AriaButton
        className={cn(
          'rounded-control border-input text-foreground flex h-9 w-full min-w-0 cursor-pointer items-center justify-between gap-2 border bg-transparent px-3 text-start text-base md:text-sm',
          'ease-standard transition-colors duration-(--duration-fast)',
          'focus-visible:border-ring',
          'disabled:bg-muted disabled:cursor-not-allowed disabled:opacity-50',
          'group-data-[invalid]/select:border-destructive group-data-[invalid]/select:focus-visible:outline-destructive'
        )}
      >
        <SelectValue className="data-[placeholder]:text-muted-foreground truncate" />
        <svg
          viewBox="0 0 16 16"
          fill="none"
          aria-hidden="true"
          className="text-muted-foreground size-4 shrink-0"
        >
          <path d="M4 6l4 4 4-4" stroke="currentColor" strokeWidth="1.5" />
        </svg>
      </AriaButton>
      <FieldMessages description={description} error={error} />
      <Popover className="rounded-surface border-border bg-popover text-popover-foreground min-w-(--trigger-width) border">
        <ListBox className="max-h-72 overflow-auto p-1">
          {options.map((option) => (
            <ListBoxItem
              key={option.value}
              id={option.value}
              textValue={option.label}
              className={cn(
                'flex cursor-default items-center justify-between gap-2 px-2 py-1.5 text-sm',
                'data-[focused]:bg-accent data-[focused]:text-accent-foreground',
                'data-[selected]:font-medium data-[disabled]:opacity-50'
              )}
            >
              {({ isSelected }) => (
                <>
                  {option.label}
                  {isSelected ? (
                    <svg
                      viewBox="0 0 16 16"
                      fill="none"
                      aria-hidden="true"
                      className="size-4"
                    >
                      <path
                        d="M3 8.5l3 3 7-7"
                        stroke="currentColor"
                        strokeWidth="2"
                      />
                    </svg>
                  ) : null}
                </>
              )}
            </ListBoxItem>
          ))}
        </ListBox>
      </Popover>
    </AriaSelect>
  );
}
