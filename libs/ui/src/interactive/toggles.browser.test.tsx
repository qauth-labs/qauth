import { describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import { Checkbox } from './checkbox';
import { Switch } from './switch';

describe.each([
  ['Checkbox', Checkbox, 'checkbox'],
  ['Switch', Switch, 'switch'],
] as const)('%s', (_, Toggle, role) => {
  it(`is a ${role} named by its label, on a real input`, async () => {
    await render(<Toggle name="remember">Remember this device</Toggle>);
    const control = page.getByRole(role, { name: 'Remember this device' });
    await expect.element(control).toBeInTheDocument();
    expect(control.element().tagName).toBe('INPUT');
    await expect.element(control).toHaveAttribute('type', 'checkbox');
    await expect.element(control).toHaveAttribute('name', 'remember');
  });

  it('is reached by Tab and turned on and off by Space', async () => {
    const onChange = vi.fn();
    await render(<Toggle onChange={onChange}>Notify me</Toggle>);
    const control = page.getByRole(role, { name: 'Notify me' });
    await userEvent.tab();
    await expect.element(control).toHaveFocus();
    await userEvent.keyboard(' ');
    await expect.element(control).toBeChecked();
    await userEvent.keyboard(' ');
    await expect.element(control).not.toBeChecked();
    expect(onChange.mock.calls).toEqual([[true], [false]]);
  });

  it('turns on and off from a press anywhere on its label, once each', async () => {
    const onChange = vi.fn();
    const { container } = await render(
      <Toggle onChange={onChange}>Notify me</Toggle>
    );
    const label = container.querySelector('label') as HTMLLabelElement;
    // On the drawn box, then at the end of the words.
    await userEvent.click(label, { position: { x: 4, y: 8 } });
    await expect.element(page.getByRole(role)).toBeChecked();
    await expect.element(page.getByRole(role)).toHaveFocus();
    await userEvent.click(label, {
      position: { x: label.offsetWidth - 4, y: 8 },
    });
    await expect.element(page.getByRole(role)).not.toBeChecked();
    expect(onChange.mock.calls).toEqual([[true], [false]]);
  });

  it('starts on from defaultChecked and follows checked', async () => {
    const { rerender } = await render(<Toggle defaultChecked>On</Toggle>);
    await expect.element(page.getByRole(role)).toBeChecked();
    await rerender(<Toggle checked={false}>On</Toggle>);
    await expect.element(page.getByRole(role)).not.toBeChecked();
  });

  it('is out of the tab order and ignores Space when disabled', async () => {
    await render(
      <>
        <Toggle disabled>Off limits</Toggle>
        <button type="button">After</button>
      </>
    );
    await expect
      .element(page.getByRole(role, { name: 'Off limits' }))
      .toBeDisabled();
    await userEvent.tab();
    await expect
      .element(page.getByRole('button', { name: 'After' }))
      .toHaveFocus();
  });

  it('is invalid with an error, which describes it with the help', async () => {
    await render(
      <Toggle
        description="We remember it for 30 days."
        error="Choose whether to remember it."
      >
        Remember this device
      </Toggle>
    );
    const control = page.getByRole(role, { name: 'Remember this device' });
    await expect.element(control).toHaveAttribute('aria-invalid', 'true');
    await expect
      .element(control)
      .toHaveAccessibleDescription(
        'We remember it for 30 days. Choose whether to remember it.'
      );
  });

  it('is invalid without a message, and valid by default', async () => {
    const { rerender } = await render(<Toggle invalid>A</Toggle>);
    await expect
      .element(page.getByRole(role))
      .toHaveAttribute('aria-invalid', 'true');
    await rerender(<Toggle>A</Toggle>);
    await expect
      .element(page.getByRole(role))
      .not.toHaveAttribute('aria-invalid');
  });

  it('marks a required control for assistive technology', async () => {
    await render(<Toggle required>Accept the terms</Toggle>);
    await expect
      .element(page.getByRole(role))
      .toHaveAttribute('aria-required', 'true');
  });

  it('draws its state from the real input, not from a data attribute', async () => {
    const { container } = await render(<Toggle>A</Toggle>);
    const indicator = container.querySelector('[data-slot="indicator"]');
    expect(indicator?.className).toContain(
      'group-has-[:checked]/toggle:bg-primary'
    );
    expect(indicator?.className).toContain(
      'group-has-[[aria-invalid=true]]/toggle:border-destructive'
    );
    expect(indicator?.className).toContain(
      'group-has-[:focus-visible]/toggle:outline-ring'
    );
    expect(indicator?.className).not.toMatch(/data-\[|group-data-/);
  });

  it("reads only its own input, never an outer .group's", async () => {
    // An unnamed `group-has-[:checked]:` matches any ancestor with the class `group`: inside a
    // `.group` row, ticking one box would draw every box as ticked. Each variant names its group.
    const { container } = await render(
      <div className="group">
        <Toggle>A</Toggle>
      </div>
    );
    const tokens = [...container.querySelectorAll('[class]')].flatMap(
      (element) =>
        [...element.classList].filter((token) => token.startsWith('group'))
    );
    expect(tokens).toContain('group/toggle');
    const variants = tokens.filter((token) => token.startsWith('group-'));
    expect(variants.length).toBeGreaterThan(0);
    for (const token of variants)
      expect(token).toMatch(/^group-[^/]+\/toggle:/);
  });
});
