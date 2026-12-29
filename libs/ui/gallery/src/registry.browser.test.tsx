import { describe, expect, it } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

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
      const listed = REGISTRY.filter(
        (entry) => entry.entry === entryPoint
      ).flatMap((entry) => entry.exports);
      expect([...listed].sort()).toEqual(
        Object.keys(ENTRIES[entryPoint]).sort()
      );
      expect(new Set(listed).size).toBe(listed.length);
    }
  );

  it('gives each page a unique kebab-case route and at least one state', () => {
    const ids = REGISTRY.map((entry) => entry.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const entry of REGISTRY) {
      expect(entry.id).toMatch(/^[a-z]+(-[a-z]+)*$/);
      expect(entry.states.length).toBeGreaterThan(0);
      expect(new Set(entry.states.map((state) => state.name)).size).toBe(
        entry.states.length
      );
    }
  });

  it('says why a component shows no focus, disabled, invalid or loading cell', () => {
    for (const entry of REGISTRY) {
      const names = new Set(entry.states.map((state) => state.name));
      const missing = ['focus', 'disabled', 'invalid', 'loading'].filter(
        (s) => !names.has(s)
      );
      if (missing.length > 0) expect(entry.notes, entry.id).toBeTruthy();
    }
  });
});

describe('the gallery pages', () => {
  it('the index links to every page', async () => {
    await render(<App path="/" />);
    for (const entry of REGISTRY) {
      expect(
        page
          .getByRole('link', { name: entry.title })
          .element()
          .getAttribute('href')
      ).toBe(`/${entry.id}`);
    }
  });

  it.each(REGISTRY.map((entry) => [entry.id, entry] as const))(
    '/%s renders every state in a light and a dark panel',
    async (id, entry) => {
      await render(<App path={`/${id}/`} />);
      for (const mode of ['light', 'dark']) {
        const panel = page.getByRole('region', {
          name: `${entry.title}, ${mode}`,
        });
        expect(panel.element().getAttribute('data-theme')).toBe(mode);
        for (const state of entry.states) {
          const heading = panel.getByRole('heading', {
            level: 3,
            name: state.name,
          });
          expect(heading.element()).toBeTruthy();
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

  it.each(OVERLAYS)('%s shows the state open, with no click', async (path) => {
    await render(<App path={path} />);
    const open = () =>
      document.querySelectorAll('[role="dialog"], [role="alertdialog"]');
    await expect.poll(open).toHaveLength(1);
  });

  it('links each open state from the light and the dark panel', async () => {
    await render(<App path="/dialog" />);
    for (const mode of ['light', 'dark']) {
      const panel = page.getByRole('region', { name: `Dialog, ${mode}` });
      const links = panel
        .getByRole('link', { name: mode })
        .elements()
        .map((link) => link.getAttribute('href'));
      expect(links).toContain(`/dialog/not-dismissible?theme=${mode}`);
    }
  });

  it('opens a dialog from its page', async () => {
    await render(<App path="/dialog" />);
    const light = page.getByRole('region', { name: 'Dialog, light' });
    await userEvent.click(
      light.getByRole('button', { name: 'Open an alert dialog' })
    );
    await expect
      .element(page.getByRole('alertdialog', { name: 'Delete this client?' }))
      .toBeVisible();
  });
});
