import type { WalkEvent } from '@qauth-labs/shared-testing/flow-walk-browser';
import { flowWalks } from '@qauth-labs/shared-testing/flow-walk-browser';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';
import { commands, type Locator, page, userEvent } from 'vitest/browser';

import type { BrandLogo } from '../server/brand-logo';
import type { BrandLogoScheme } from '../server/brand-logo-path';
import { OPERATOR_VIEW } from '../testing/operator-view';
import { ONE_PIXEL_PNG } from '../testing/png';
import {
  button,
  type OpenedPage,
  openPage,
  press,
  walkPage,
} from '../testing/provider-page';
import { BrandLogoSection } from './brand-logo';

/**
 * Every way through the logo section of the brand screen (graphs/flows/admin/brand-logo), for either scheme:
 * its row changes and the other's does not. What the brand logo route answers is the test's; what the console's
 * server answers is walked by src/brand-logo.flow.test.ts.
 */

vi.mock('../server/csrf', () => ({ csrfValue: vi.fn(), isCsrfValue: vi.fn() }));
vi.mock('../server/request-context', () => ({ currentRequest: vi.fn() }));

const en = translatorFor('en');
const { walk } = flowWalks('admin/brand-logo', commands);

const TEXTS = {
  light: {
    label: en.t('admin.brand.logo.light'),
    alt: en.t('admin.brand.logo.alt-light'),
    upload: en.t('admin.brand.logo.upload-light'),
    remove: en.t('admin.brand.logo.remove-light'),
    confirm: en.t('admin.brand.logo.confirm-title-light'),
  },
  dark: {
    label: en.t('admin.brand.logo.dark'),
    alt: en.t('admin.brand.logo.alt-dark'),
    upload: en.t('admin.brand.logo.upload-dark'),
    remove: en.t('admin.brand.logo.remove-dark'),
    confirm: en.t('admin.brand.logo.confirm-title-dark'),
  },
};
const NONE = en.t('admin.brand.logo.none');
const SAVING = en.t('admin.brand.logo.saving');
const NOT_PNG = en.t('admin.brand.logo.not-png');
const TOO_LARGE = en.t('admin.brand.logo.too-large');
const REFUSAL = 'The logo is 4096 by 64 pixels; each side must be 1 to 2048.';

const logo = (of: BrandLogoScheme, width: number): BrandLogo => ({
  scheme: of,
  mediaType: 'image/png',
  width,
  height: 64,
  size: 2_048,
  sha256: String(width % 7).repeat(64),
  updatedAt: '2026-12-01T09:00:00.000Z',
});

const PNG = Uint8Array.from(atob(ONE_PIXEL_PNG), (byte) => byte.charCodeAt(0));
const png = (...parts: BlobPart[]) =>
  new File(parts, 'logo.png', { type: 'image/png' });

/** A file an admin chooses, what the graph calls it, and what the page says of it. */
interface Chosen {
  readonly file: 'png' | 'notPng' | 'tooLarge';
  readonly held: File;
  readonly refusal?: string;
}
const GOOD: Chosen = { file: 'png', held: png(PNG) };
const GIF: Chosen = {
  file: 'notPng',
  held: new File(['GIF89a'], 'logo.gif', { type: 'image/gif' }),
  refusal: NOT_PNG,
};
/** Named and typed as a PNG, which its first bytes are not. */
const DISGUISED: Chosen = {
  file: 'notPng',
  held: png('GIF89a'),
  refusal: NOT_PNG,
};
const LARGE: Chosen = {
  file: 'tooLarge',
  held: png(PNG, new Uint8Array(256 * 1024)),
  refusal: TOO_LARGE,
};

let scheme: BrandLogoScheme;
let opened: OpenedPage;
let shown: BrandLogo | null;
/** The files the walk chooses, in their order. */
let files: Chosen[];
/** The error under the field, `null` for none. */
let error: string | null;
/** How many removals the admin confirmed: no other is sent. */
let confirmed: number;

const row = () =>
  page.getByRole('group', { name: TEXTS[scheme].label, exact: true });
const says = (held: Locator, text: string) =>
  expect.poll(() => held.query()?.textContent).toContain(text);
const input = () => page.getByLabelText(TEXTS[scheme].upload, { exact: true });
const dialog = page.getByRole('alertdialog');
const removals = () =>
  opened.posted.filter(({ body }) => body.action === 'delete').length;

/** The row shows the logo the page knows of, or that there is none; the other scheme's row still has none. */
const showsRow = async () => {
  const other = page.getByRole('group', {
    name: TEXTS[scheme === 'light' ? 'dark' : 'light'].label,
    exact: true,
  });
  await says(other, NONE);
  const picture = row().getByRole('img', { name: TEXTS[scheme].alt });
  if (shown === null) {
    await says(row(), NONE);
    await expect.element(picture).not.toBeInTheDocument();
    await expect.element(button(TEXTS[scheme].remove)).not.toBeInTheDocument();
    return;
  }
  await expect
    .element(picture)
    .toHaveAttribute('src', `/settings/brand/logo/${scheme}?v=${shown.sha256}`);
  await says(
    row(),
    en.t('admin.brand.logo.details', {
      width: shown.width,
      height: shown.height,
      kibibytes: '2.0',
    })
  );
};
/** The row waits for the admin, and says `error` under its field when there is one. */
const idle = async () => {
  await expect.element(dialog).not.toBeInTheDocument();
  await showsRow();
  await expect.element(input()).toBeEnabled();
  const alert = row().getByRole('alert');
  if (error === null) {
    await expect.element(alert).not.toBeInTheDocument();
    return;
  }
  await says(alert, error);
  await expect
    .element(input())
    .toHaveAccessibleDescription(
      expect.stringContaining(error) as unknown as string
    );
};
const waits = async () => {
  await says(row(), SAVING);
  await expect.element(input()).toBeDisabled();
  await expect.element(row().getByRole('alert')).not.toBeInTheDocument();
  if (shown !== null)
    await expect.element(button(TEXTS[scheme].remove)).toBeDisabled();
};
const done = async (text: string) => {
  await showsRow();
  await says(row(), text);
  expect(row().element().textContent).not.toContain(SAVING);
};
const refuse = (
  status: number,
  code: string,
  says: string,
  refusal?: string
) => {
  error = says;
  opened.answer({
    kind: 'refused',
    status,
    code,
    ...(refusal === undefined ? {} : { refusal }),
  });
};

const steps = {
  events: {
    CHOOSE_FILE: async () => {
      const next = files.shift();
      if (next === undefined) throw new Error('the walk has no file left');
      error = next.refusal ?? null;
      await userEvent.upload(input(), next.held);
    },
    REMOVE: () => press(TEXTS[scheme].remove),
    CONFIRM: async () => {
      confirmed += 1;
      error = null;
      await userEvent.click(
        dialog.getByRole('button', { name: en.t('admin.brand.logo.confirm') })
      );
    },
    CANCEL: async () => {
      await userEvent.click(
        dialog.getByRole('button', {
          name: en.t('admin.administration.cancel'),
        })
      );
      await expect.element(button(TEXTS[scheme].remove)).toHaveFocus();
    },
    DONE: (from: string) => {
      shown = from === 'removing' ? null : logo(scheme, 120);
      opened.answer({ kind: 'done', logo: shown });
    },
    'FAIL.imageRefused': () =>
      refuse(
        422,
        'unprocessable_content',
        en.t('admin.brand.logo.refused-image', { refusal: REFUSAL }),
        REFUSAL
      ),
    'FAIL.changed': () =>
      refuse(412, 'precondition_failed', en.t('admin.brand.logo.changed')),
    'FAIL.tooLarge': () => refuse(413, 'content_too_large', TOO_LARGE),
    'FAIL.refused': (from: string) => {
      if (from === 'removing') {
        refuse(
          404,
          'not_found',
          en.t('admin.brand.logo.refused', { errorCode: 'not_found' })
        );
        return;
      }
      error = en.t('admin.brand.logo.signed-out');
      opened.answer({ kind: 'signedOut' }, 401);
    },
    'FAIL.unanswered': () => {
      error = en.t('admin.brand.logo.lost');
      opened.drop();
    },
  },
  states: {
    showing: async () => {
      expect(error).toBeNull();
      await idle();
    },
    // The page decides at once: what it decided is the next state's.
    checkingFile: () => undefined,
    fileRefused: async () => {
      expect([NOT_PNG, TOO_LARGE]).toContain(error);
      await idle();
      expect(opened.posted).toEqual([]);
    },
    uploading: async () => {
      await waits();
      expect(opened.posted.at(-1)).toEqual({
        route: '/actions/brand-logo',
        body: {
          csrf: OPERATOR_VIEW.csrf,
          realmId: OPERATOR_VIEW.selected.id,
          scheme,
          action: 'put',
          ifMatch: shown === null ? '"none"' : `"${shown.sha256}"`,
          image: ONE_PIXEL_PNG,
        },
      });
    },
    confirmingRemoval: async () => {
      await expect.element(dialog).toHaveAccessibleName(TEXTS[scheme].confirm);
      expect(removals()).toBe(confirmed);
    },
    removing: async () => {
      await expect.element(dialog).not.toBeInTheDocument();
      await waits();
      expect(removals()).toBe(confirmed);
      expect(opened.posted.at(-1)?.body).toMatchObject({ scheme });
    },
    notMade: async () => {
      expect(error).not.toBeNull();
      await idle();
    },
    saved: () => done(en.t('admin.brand.logo.saved')),
    removed: async () => {
      await done(en.t('admin.brand.logo.removed'));
      // Its button is gone: the focus is on the field that takes the scheme's next logo.
      await expect.element(input()).toHaveFocus();
    },
  },
};

// outside replay: a file the page refuses, a refusal, and a logo to remove, which no realm of the checks starts with
describe('the logo of a scheme, as graphs/flows/admin/brand-logo draws it', () => {
  it.for<{
    readonly what: string;
    readonly scheme: BrandLogoScheme;
    readonly stored: 'none' | 'some';
    readonly files?: readonly [Chosen, ...Chosen[]];
    readonly events: readonly string[];
    readonly ends: 'saved' | 'removed' | 'notMade';
  }>([
    {
      what: 'files that are no PNG, by their type and by their bytes, one too large, then a PNG',
      scheme: 'light',
      stored: 'none',
      files: [GIF, DISGUISED, LARGE, GOOD],
      events: [...Array.from({ length: 4 }, () => 'CHOOSE_FILE'), 'DONE'],
      ends: 'saved',
    },
    {
      what: 'an image the admin API refuses, one it finds too large, a logo changed meanwhile, then saved',
      scheme: 'dark',
      stored: 'some',
      files: [GOOD, GOOD, GOOD, GOOD],
      events: [
        ...['CHOOSE_FILE', 'FAIL.imageRefused', 'CHOOSE_FILE'],
        ...['FAIL.tooLarge', 'CHOOSE_FILE', 'FAIL.changed', 'CHOOSE_FILE'],
        'DONE',
      ],
      ends: 'saved',
    },
    {
      what: 'an upload whose session ended, then one nobody answered',
      scheme: 'light',
      stored: 'none',
      files: [GOOD, GOOD],
      events: ['CHOOSE_FILE', 'FAIL.refused', 'CHOOSE_FILE', 'FAIL.unanswered'],
      ends: 'notMade',
    },
    {
      what: 'a removal cancelled, then confirmed',
      scheme: 'dark',
      stored: 'some',
      events: ['REMOVE', 'CANCEL', 'REMOVE', 'CONFIRM', 'DONE'],
      ends: 'removed',
    },
    {
      what: 'a removal cancelled after a file that cannot be a logo, whose error stays',
      scheme: 'light',
      stored: 'some',
      files: [LARGE],
      events: ['CHOOSE_FILE', 'REMOVE', 'CANCEL', 'REMOVE', 'CONFIRM', 'DONE'],
      ends: 'removed',
    },
    {
      what: 'a removal refused, cancelled the next time with its error kept, then one nobody answered',
      scheme: 'light',
      stored: 'some',
      events: [
        ...['REMOVE', 'CONFIRM', 'FAIL.refused', 'REMOVE', 'CANCEL'],
        ...['REMOVE', 'CONFIRM', 'FAIL.unanswered'],
      ],
      ends: 'notMade',
    },
  ])('$what', async (way) => {
    const [first = GOOD, ...later] = way.files ?? [];
    const next = [...later];
    let chosen = 0;
    const events = way.events.map((event): WalkEvent => {
      if (event !== 'CHOOSE_FILE') return event;
      chosen += 1;
      // The graph starts with the first file; each later one is what the admin chooses then.
      return chosen === 1
        ? event
        : { event, then: { file: next.shift()?.file ?? '' } };
    });
    await walk(
      {
        from: 'showing',
        given: {
          stored: way.stored,
          file: first.file,
          site: 'own',
          address: 'current',
        },
        events,
        ends: way.ends,
      },
      async (path) => {
        scheme = way.scheme;
        shown = way.stored === 'some' ? logo(scheme, 240) : null;
        files = [first, ...later];
        error = null;
        confirmed = 0;
        const saved = shown;
        opened = await openPage('/settings/brand', () => (
          <BrandLogoSection
            csrf={OPERATOR_VIEW.csrf}
            realmId={OPERATOR_VIEW.selected.id}
            logos={{ kind: 'shown', light: null, dark: null, [scheme]: saved }}
          />
        ));
        await steps.states.showing();
        await walkPage(path, steps);
        return { body: { outcome: way.ends } };
      }
    );
  });
});
