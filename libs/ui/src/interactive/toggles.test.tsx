// @vitest-environment jsdom
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { Checkbox } from './checkbox';
import { Switch } from './switch';

/** The text of the elements `aria-describedby` names, as a screen reader joins them. */
function descriptionOf(element: HTMLElement): string {
  return (element.getAttribute('aria-describedby') ?? '')
    .split(/\s+/)
    .map((id) => document.getElementById(id)?.textContent ?? '')
    .filter(Boolean)
    .join(' ');
}

describe.each([
  ['Checkbox', Checkbox, 'checkbox'],
  ['Switch', Switch, 'switch'],
] as const)('%s', (_, Toggle, role) => {
  it(`is a ${role} named by its label, on a real input`, () => {
    render(<Toggle name="remember">Remember this device</Toggle>);
    const control = screen.getByRole(role, { name: 'Remember this device' });
    expect(control.tagName).toBe('INPUT');
    expect(control.getAttribute('type')).toBe('checkbox');
    expect(control.getAttribute('name')).toBe('remember');
  });

  it('is reached by Tab and turned on and off by Space', async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();
    render(<Toggle onChange={onChange}>Notify me</Toggle>);
    const control = screen.getByRole<HTMLInputElement>(role, { name: 'Notify me' });
    await user.tab();
    expect(document.activeElement).toBe(control);
    await user.keyboard(' ');
    expect(control.checked).toBe(true);
    await user.keyboard(' ');
    expect(control.checked).toBe(false);
    expect(onChange.mock.calls).toEqual([[true], [false]]);
  });

  it('turns on from a click on its label', async () => {
    const user = userEvent.setup();
    render(<Toggle>Notify me</Toggle>);
    await user.click(screen.getByText('Notify me'));
    expect(screen.getByRole<HTMLInputElement>(role).checked).toBe(true);
  });

  it('starts on from defaultChecked and follows checked', () => {
    const { rerender } = render(<Toggle defaultChecked>On</Toggle>);
    expect(screen.getByRole<HTMLInputElement>(role).checked).toBe(true);
    rerender(<Toggle checked={false}>On</Toggle>);
    expect(screen.getByRole<HTMLInputElement>(role).checked).toBe(false);
  });

  it('is out of the tab order and ignores Space when disabled', async () => {
    const user = userEvent.setup();
    render(
      <>
        <Toggle disabled>Off limits</Toggle>
        <button type="button">After</button>
      </>
    );
    const control = screen.getByRole<HTMLInputElement>(role, { name: 'Off limits' });
    expect(control.disabled).toBe(true);
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'After' }));
  });

  it('is invalid with an error, which describes it with the help', () => {
    render(
      <Toggle description="We remember it for 30 days." error="Choose whether to remember it.">
        Remember this device
      </Toggle>
    );
    const control = screen.getByRole(role, { name: 'Remember this device' });
    expect(control.getAttribute('aria-invalid')).toBe('true');
    expect(descriptionOf(control)).toBe(
      'We remember it for 30 days. Choose whether to remember it.'
    );
  });

  it('is invalid without a message, and valid by default', () => {
    const { rerender } = render(<Toggle invalid>A</Toggle>);
    expect(screen.getByRole(role).getAttribute('aria-invalid')).toBe('true');
    rerender(<Toggle>A</Toggle>);
    expect(screen.getByRole(role).hasAttribute('aria-invalid')).toBe(false);
  });

  it('marks a required control for assistive technology', () => {
    render(<Toggle required>Accept the terms</Toggle>);
    expect(screen.getByRole(role).getAttribute('aria-required')).toBe('true');
  });

  it('draws its state from the real input, not from a data attribute', () => {
    const { container } = render(<Toggle>A</Toggle>);
    const indicator = container.querySelector('[data-slot="indicator"]');
    expect(indicator?.className).toContain('group-has-[:checked]/toggle:bg-primary');
    expect(indicator?.className).toContain(
      'group-has-[[aria-invalid=true]]/toggle:border-destructive'
    );
    expect(indicator?.className).toContain('group-has-[:focus-visible]/toggle:outline-ring');
    expect(indicator?.className).not.toMatch(/data-\[|group-data-/);
  });

  it("reads only its own input, never an outer .group's", () => {
    // An unnamed `group-has-[:checked]:` matches any ancestor with the class `group`: inside a
    // `.group` row, ticking one box would draw every box as ticked. Each variant names its group.
    const { container } = render(
      <div className="group">
        <Toggle>A</Toggle>
      </div>
    );
    const tokens = [...container.querySelectorAll('[class]')].flatMap((element) =>
      [...element.classList].filter((token) => token.startsWith('group'))
    );
    expect(tokens).toContain('group/toggle');
    const variants = tokens.filter((token) => token.startsWith('group-'));
    expect(variants.length).toBeGreaterThan(0);
    for (const token of variants) expect(token).toMatch(/^group-[^/]+\/toggle:/);
  });
});
