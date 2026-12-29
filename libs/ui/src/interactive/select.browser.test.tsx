import { describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import { Select, type SelectOption } from './select';

const LANGUAGES: SelectOption[] = [
  { value: 'en', label: 'English' },
  { value: 'ja', label: 'Japanese' },
  { value: 'tr', label: 'Turkish' },
  { value: 'de', label: 'German', disabled: true },
];

/** The hidden native `<select>` React Aria writes for the form. */
function nativeSelect(container: HTMLElement): HTMLSelectElement {
  const select = container.querySelector('select');
  if (!select) throw new Error('no native select');
  return select;
}

describe('Select', () => {
  it('is a button that opens a list box, named by its label and its value', async () => {
    await render(
      <Select label="Language" options={LANGUAGES} defaultValue="ja" />
    );
    const trigger = page.getByRole('button', { name: 'Japanese Language' });
    await expect.element(trigger).toHaveAttribute('aria-haspopup', 'listbox');
    await expect.element(trigger).toHaveAttribute('aria-expanded', 'false');
  });

  it('opens with the arrow keys, moves, and picks an option with Enter', async () => {
    const onChange = vi.fn();
    const { container } = await render(
      <Select
        label="Language"
        name="locale"
        options={LANGUAGES}
        onChange={onChange}
      />
    );
    await userEvent.tab();
    const trigger = page.getByRole('button', { name: /Language/ }).element();
    expect(document.activeElement).toBe(trigger);

    await userEvent.keyboard('{ArrowDown}');
    const listbox = page.getByRole('listbox');
    await expect
      .poll(() =>
        listbox
          .getByRole('option')
          .elements()
          .map((o) => o.textContent)
      )
      .toEqual(['English', 'Japanese', 'Turkish', 'German']);
    await expect
      .poll(() => document.activeElement?.textContent)
      .toBe('English');
    await userEvent.keyboard('{ArrowDown}{Enter}');

    await expect.element(listbox).not.toBeInTheDocument();
    expect(onChange).toHaveBeenCalledWith('ja');
    expect(
      page.getByRole('button', { name: 'Japanese Language' }).element()
    ).toBe(trigger);
    expect(nativeSelect(container).value).toBe('ja');
  });

  it('closes on Escape without changing the value', async () => {
    const onChange = vi.fn();
    await render(
      <Select
        label="Language"
        options={LANGUAGES}
        defaultValue="en"
        onChange={onChange}
      />
    );
    await userEvent.tab();
    await userEvent.keyboard('{ArrowDown}');
    await expect.element(page.getByRole('listbox')).toBeVisible();
    await userEvent.keyboard('{ArrowDown}{Escape}');
    await expect.element(page.getByRole('listbox')).not.toBeInTheDocument();
    expect(onChange).not.toHaveBeenCalled();
    await expect
      .element(page.getByRole('button', { name: 'English Language' }))
      .toBeVisible();
  });

  it('cannot pick a disabled option', async () => {
    await render(<Select label="Language" options={LANGUAGES} />);
    await userEvent.click(page.getByRole('button', { name: /Language/ }));
    await expect
      .element(page.getByRole('option', { name: 'German' }))
      .toHaveAttribute('aria-disabled', 'true');
  });

  it('is out of the tab order when disabled', async () => {
    await render(
      <>
        <Select label="Language" options={LANGUAGES} disabled />
        <button type="button">After</button>
      </>
    );
    await expect
      .element(page.getByRole('button', { name: /Language/ }))
      .toBeDisabled();
    await userEvent.tab();
    await expect
      .element(page.getByRole('button', { name: 'After' }))
      .toHaveFocus();
  });

  it('is invalid with an error, which describes it with the help', async () => {
    const { container } = await render(
      <Select
        label="Language"
        options={LANGUAGES}
        description="The language of the pages."
        error="Choose a language."
      />
    );
    await expect
      .element(page.getByRole('button', { name: /Language/ }))
      .toHaveAccessibleDescription(
        'The language of the pages. Choose a language.'
      );
    expect(
      container
        .querySelector('[data-qauth-control="select"]')
        ?.getAttribute('data-invalid')
    ).toBe('true');
  });

  it("reads only its own state, never an outer .group's", async () => {
    const { container } = await render(
      <div className="group" data-invalid="">
        <Select label="Language" options={LANGUAGES} />
      </div>
    );
    const variants = [...container.querySelectorAll('[class]')].flatMap(
      (element) =>
        [...element.classList].filter((token) => token.startsWith('group-'))
    );
    expect(variants.length).toBeGreaterThan(0);
    for (const token of variants)
      expect(token).toMatch(/^group-[^/]+\/select:/);
  });

  it('shows the placeholder while nothing is chosen', async () => {
    await render(
      <Select label="Language" options={LANGUAGES} placeholder="Choose one" />
    );
    await expect
      .element(page.getByRole('button', { name: 'Choose one Language' }))
      .toBeVisible();
  });
});
