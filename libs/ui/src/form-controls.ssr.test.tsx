import { renderToString } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import { Checkbox, Select, Switch } from './interactive';
import { FormField, Input } from './primitives';

/**
 * Every form control shows its label, its value and its error in the server's HTML: no effect
 * runs in `renderToString`, so nothing here waits for the client (ADR-020 §5, criterion 5).
 */
describe('form controls on the server', () => {
  it('Input in a FormField: label, value and error', () => {
    const html = renderToString(
      <FormField label="Email" htmlFor="email" error="Enter an email address.">
        <Input
          id="email"
          name="email"
          defaultValue="ada@example.com"
          aria-invalid="true"
        />
      </FormField>
    );
    expect(html).toContain('<label');
    expect(html).toContain('>Email</label>');
    expect(html).toContain('value="ada@example.com"');
    expect(html).toContain('aria-invalid="true"');
    expect(html).toContain('Enter an email address.');
  });

  it.each([
    ['Checkbox', Checkbox, ''],
    ['Switch', Switch, ' role="switch"'],
  ] as const)('%s: label, checked state and error', (_, Toggle, role) => {
    const html = renderToString(
      <Toggle
        name="remember"
        value="yes"
        defaultChecked
        error="Choose whether to remember it."
      >
        Remember this device
      </Toggle>
    );
    expect(html).toContain('Remember this device');
    expect(html).toMatch(
      new RegExp(`<input [^>]*type="checkbox"[^>]*${role}[^>]*>`)
    );
    expect(html).toMatch(
      /<input [^>]*name="remember"[^>]*checked=""[^>]*value="yes"/
    );
    expect(html).toContain('aria-invalid="true"');
    expect(html).toContain('Choose whether to remember it.');
  });

  it('Checkbox: off when not checked', () => {
    const html = renderToString(<Checkbox name="remember">Remember</Checkbox>);
    expect(html).toMatch(/<input [^>]*type="checkbox"/);
    expect(html).not.toMatch(/<input [^>]*\bchecked=/);
    expect(html).not.toMatch(/<input [^>]*aria-invalid=/);
  });

  it('Select: label, chosen value (shown and in the form) and error', () => {
    const html = renderToString(
      <Select
        label="Language"
        name="locale"
        defaultValue="ja"
        error="Choose a language."
        options={[
          { value: 'en', label: 'English' },
          { value: 'ja', label: 'Japanese' },
        ]}
      />
    );
    expect(html).toContain('>Language</span>');
    expect(html).toMatch(
      /<button [^>]*aria-haspopup="listbox"[^>]*>.*Japanese.*<\/button>/
    );
    expect(html).toContain('<option value="ja" selected="">Japanese</option>');
    expect(html).toContain('Choose a language.');
    expect(html).toContain('data-invalid="true"');
  });

  it('Select: the placeholder when nothing is chosen', () => {
    const html = renderToString(
      <Select
        label="Language"
        placeholder="Choose one"
        options={[{ value: 'en', label: 'English' }]}
      />
    );
    expect(html).toContain('Choose one');
    expect(html).toContain('data-placeholder="true"');
  });
});
