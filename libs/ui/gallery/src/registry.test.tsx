// @vitest-environment jsdom
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';

import * as wizardEntry from '../../src/client-wizard/index';
import * as staticEntry from '../../src/index';
import * as interactiveEntry from '../../src/interactive/index';
import { App } from './app';
import { type EntryPoint, REGISTRY, stateSlug } from './registry';

const ENTRIES: Record<EntryPoint, Record<string, unknown>> = {
  static: staticEntry,
  interactive: interactiveEntry,
  'client-wizard': wizardEntry,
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

  const OVERLAYS = REGISTRY.flatMap((entry) =>
    entry.states
      .filter((state) => state.overlay !== undefined)
      .map((state) => [`/${entry.id}/${stateSlug(state)}`, entry.id] as const)
  );

  it('gives every dialog page its open states, each on a page of its own', () => {
    expect(OVERLAYS.map(([, id]) => id)).toEqual(
      expect.arrayContaining([
        'dialog',
        'secret-reveal',
        'step-up-dialog',
        'confirm-dialog',
        'command-palette',
      ])
    );
    expect(new Set(OVERLAYS.map(([path]) => path)).size).toBe(OVERLAYS.length);
  });

  it.each(OVERLAYS)('%s shows the state open, with no click', (path) => {
    render(<App path={path} />);
    const open = document.querySelectorAll('[role="dialog"], [role="alertdialog"]');
    expect(open).toHaveLength(1);
  });

  it('links each open state from the light and the dark panel', () => {
    render(<App path="/dialog" />);
    for (const mode of ['light', 'dark']) {
      const panel = screen.getByRole('region', { name: `Dialog, ${mode}` });
      const links = within(panel)
        .getAllByRole('link', { name: mode })
        .map((link) => link.getAttribute('href'));
      expect(links).toContain(`/dialog/not-dismissible?theme=${mode}`);
    }
  });

  it('opens a dialog from its page', async () => {
    const user = userEvent.setup();
    render(<App path="/dialog" />);
    const light = screen.getByRole('region', { name: 'Dialog, light' });
    await user.click(within(light).getByRole('button', { name: 'Open an alert dialog' }));
    expect(screen.getByRole('alertdialog', { name: 'Delete this client?' })).toBeTruthy();
  });
});
