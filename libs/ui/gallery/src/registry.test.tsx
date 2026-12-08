// @vitest-environment jsdom
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';

import * as staticEntry from '../../src/index';
import * as interactiveEntry from '../../src/interactive/index';
import { App } from './app';
import { type EntryPoint, REGISTRY } from './registry';

const ENTRIES: Record<EntryPoint, Record<string, unknown>> = {
  static: staticEntry,
  interactive: interactiveEntry,
};

describe('the gallery registry', () => {
  it.each(Object.keys(ENTRIES) as EntryPoint[])(
    'lists every export of the %s entry, and nothing else',
    (entryPoint) => {
      const listed = REGISTRY.filter((entry) => entry.entry === entryPoint).flatMap(
        (entry) => entry.exports
      );
      expect([...listed].sort()).toEqual(Object.keys(ENTRIES[entryPoint]).sort());
      expect(new Set(listed).size).toBe(listed.length);
    }
  );

  it('gives each page a unique kebab-case route and at least one state', () => {
    const ids = REGISTRY.map((entry) => entry.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const entry of REGISTRY) {
      expect(entry.id).toMatch(/^[a-z]+(-[a-z]+)*$/);
      expect(entry.states.length).toBeGreaterThan(0);
      expect(new Set(entry.states.map((state) => state.name)).size).toBe(entry.states.length);
    }
  });

  it('says why a component shows no focus, disabled, invalid or loading cell', () => {
    for (const entry of REGISTRY) {
      const names = new Set(entry.states.map((state) => state.name));
      const missing = ['focus', 'disabled', 'invalid', 'loading'].filter((s) => !names.has(s));
      if (missing.length > 0) expect(entry.notes, entry.id).toBeTruthy();
    }
  });
});

describe('the gallery pages', () => {
  it('the index links to every page', () => {
    render(<App path="/" />);
    for (const entry of REGISTRY) {
      expect(screen.getByRole('link', { name: entry.title }).getAttribute('href')).toBe(
        `/${entry.id}`
      );
    }
  });

  it.each(REGISTRY.map((entry) => [entry.id, entry] as const))(
    '/%s renders every state in a light and a dark panel',
    (id, entry) => {
      render(<App path={`/${id}/`} />);
      for (const mode of ['light', 'dark']) {
        const panel = screen.getByRole('region', { name: `${entry.title}, ${mode}` });
        expect(panel.getAttribute('data-theme')).toBe(mode);
        for (const state of entry.states) {
          expect(within(panel).getByRole('heading', { level: 3, name: state.name })).toBeTruthy();
        }
      }
    }
  );

  it('opens a dialog from its page', async () => {
    const user = userEvent.setup();
    render(<App path="/dialog" />);
    const light = screen.getByRole('region', { name: 'Dialog, light' });
    await user.click(within(light).getByRole('button', { name: 'Open an alert dialog' }));
    expect(screen.getByRole('alertdialog', { name: 'Delete this client?' })).toBeTruthy();
  });
});
