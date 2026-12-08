// @vitest-environment jsdom
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';

import { Select, type SelectOption } from './select';

const LANGUAGES: SelectOption[] = [
  { value: 'en', label: 'English' },
  { value: 'ja', label: 'Japanese' },
  { value: 'tr', label: 'Turkish' },
  { value: 'de', label: 'German', disabled: true },
];

function descriptionOf(element: HTMLElement): string {
  return (element.getAttribute('aria-describedby') ?? '')
    .split(/\s+/)
    .map((id) => document.getElementById(id)?.textContent ?? '')
    .filter(Boolean)
    .join(' ');
}

/** The hidden native `<select>` React Aria writes for the form. */
function nativeSelect(container: HTMLElement): HTMLSelectElement {
  const select = container.querySelector('select');
  if (!select) throw new Error('no native select');
  return select;
}

describe('Select', () => {
  it('is a button that opens a list box, named by its label and its value', () => {
    render(<Select label="Language" options={LANGUAGES} defaultValue="ja" />);
    const trigger = screen.getByRole('button', { name: 'Japanese Language' });
    expect(trigger.getAttribute('aria-haspopup')).toBe('listbox');
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
  });

  it('opens with the arrow keys, moves, and picks an option with Enter', async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();
    const { container } = render(
      <Select label="Language" name="locale" options={LANGUAGES} onChange={onChange} />
    );
    await user.tab();
    const trigger = screen.getByRole('button', { name: /Language/ });
    expect(document.activeElement).toBe(trigger);

    await user.keyboard('{ArrowDown}');
    const listbox = screen.getByRole('listbox');
    expect(
      within(listbox)
        .getAllByRole('option')
        .map((o) => o.textContent)
    ).toEqual(['English', 'Japanese', 'Turkish', 'German']);
    expect(document.activeElement?.textContent).toBe('English');
    await user.keyboard('{ArrowDown}{Enter}');

    expect(onChange).toHaveBeenCalledWith('ja');
    expect(screen.queryByRole('listbox')).toBeNull();
    expect(screen.getByRole('button', { name: 'Japanese Language' })).toBe(trigger);
    expect(nativeSelect(container).value).toBe('ja');
  });

  it('closes on Escape without changing the value', async () => {
    const user = userEvent.setup();
    const onChange = vi.fn();
    render(<Select label="Language" options={LANGUAGES} defaultValue="en" onChange={onChange} />);
    await user.tab();
    await user.keyboard('{ArrowDown}');
    expect(screen.getByRole('listbox')).toBeTruthy();
    await user.keyboard('{ArrowDown}{Escape}');
    expect(screen.queryByRole('listbox')).toBeNull();
    expect(onChange).not.toHaveBeenCalled();
    expect(screen.getByRole('button', { name: 'English Language' })).toBeTruthy();
  });

  it('cannot pick a disabled option', async () => {
    const user = userEvent.setup();
    render(<Select label="Language" options={LANGUAGES} />);
    await user.click(screen.getByRole('button', { name: /Language/ }));
    expect(screen.getByRole('option', { name: 'German' }).getAttribute('aria-disabled')).toBe(
      'true'
    );
  });

  it('is out of the tab order when disabled', async () => {
    const user = userEvent.setup();
    render(
      <>
        <Select label="Language" options={LANGUAGES} disabled />
        <button type="button">After</button>
      </>
    );
    expect(screen.getByRole<HTMLButtonElement>('button', { name: /Language/ }).disabled).toBe(true);
    await user.tab();
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'After' }));
  });

  it('is invalid with an error, which describes it with the help', () => {
    const { container } = render(
      <Select
        label="Language"
        options={LANGUAGES}
        description="The language of the pages."
        error="Choose a language."
      />
    );
    const trigger = screen.getByRole('button', { name: /Language/ });
    expect(descriptionOf(trigger)).toBe('The language of the pages. Choose a language.');
    expect(
      container.querySelector('[data-qauth-control="select"]')?.getAttribute('data-invalid')
    ).toBe('true');
  });

  it("reads only its own state, never an outer .group's", () => {
    const { container } = render(
      <div className="group" data-invalid="">
        <Select label="Language" options={LANGUAGES} />
      </div>
    );
    const variants = [...container.querySelectorAll('[class]')].flatMap((element) =>
      [...element.classList].filter((token) => token.startsWith('group-'))
    );
    expect(variants.length).toBeGreaterThan(0);
    for (const token of variants) expect(token).toMatch(/^group-[^/]+\/select:/);
  });

  it('shows the placeholder while nothing is chosen', () => {
    render(<Select label="Language" options={LANGUAGES} placeholder="Choose one" />);
    expect(screen.getByRole('button', { name: 'Choose one Language' })).toBeTruthy();
  });
});
