import { flowWalks } from '@qauth-labs/shared-testing/flow-walk-browser';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';
import { commands, page, userEvent } from 'vitest/browser';

import {
  CLIENT,
  type OpenClientPage,
  openClientPage,
} from '../testing/client-page';
import { ONE_PIXEL_PNG } from '../testing/png';
import { button, press, says, saysNot } from '../testing/review-page';
import { walkPage, type Way } from '../testing/walk-page';

/**
 * EVERY WAY THROUGH THE LOGO SECTION OF A CLIENT'S PAGE (graphs/flows/admin/client-logo), on the page in
 * Chromium. What the client logo route answers is the test's. What the console's server answers is walked
 * by src/clients.flow.test.ts.
 */

vi.mock('../server/csrf', () => ({ csrfValue: vi.fn(), isCsrfValue: vi.fn() }));
vi.mock('../server/request-context', () => ({ currentRequest: vi.fn() }));
vi.mock('@tanstack/react-start', () => ({
  createServerOnlyFn: (load: unknown) => load,
}));
vi.mock('@tanstack/react-router', async (importOriginal) => {
  const { CONSOLE_VIEW } = await import('../testing/console-view');
  return {
    ...(await importOriginal<typeof import('@tanstack/react-router')>()),
    getRouteApi: () => ({ useLoaderData: () => CONSOLE_VIEW }),
  };
});

const en = translatorFor('en');

const { walk } = flowWalks('admin/client-logo', commands);

const logo = (width: number) => ({
  mediaType: 'image/png' as const,
  width,
  height: 64,
  size: 2_048,
  sha256: String(width % 10).repeat(64),
  path: `/interaction/v1-rc.0/client/${CLIENT.id}/logo/${width}`,
  updatedAt: '2026-12-01T09:00:00.000Z',
});
const STORED = logo(240);
const UPLOADED = logo(120);

const PNG = Uint8Array.from(atob(ONE_PIXEL_PNG), (byte) => byte.charCodeAt(0));

/** The files of the graph's `file`, and what the page says of one that cannot be a logo. */
const FILES: Readonly<
  Record<string, readonly { readonly file: File; readonly refusal?: string }[]>
> = {
  png: [{ file: new File([PNG], 'logo.png', { type: 'image/png' }) }],
  notPng: [
    {
      file: new File(['GIF89a'], 'logo.gif', { type: 'image/gif' }),
      refusal: en.t('admin.brand.logo.not-png'),
    },
    {
      file: new File(['GIF89a'], 'logo.png', { type: 'image/png' }),
      refusal: en.t('admin.brand.logo.not-png'),
    },
  ],
  tooLarge: [
    {
      file: new File([PNG, new Uint8Array(256 * 1024)], 'logo.png', {
        type: 'image/png',
      }),
      refusal: en.t('admin.brand.logo.too-large'),
    },
  ],
};

const DETAILS = (shown: typeof STORED) =>
  en.t('admin.brand.logo.details', {
    width: shown.width,
    height: shown.height,
    kibibytes: '2.0',
  });
const NONE = en.t('admin.brand.logo.none');
const REFUSAL = 'The logo is 4096 by 64 pixels; each side must be 1 to 1024.';

let opened: OpenClientPage;
/** The files the walk chooses, in order, and what the page says last. */
let files: (typeof FILES)[string][number][] = [];
let message = '';
let shown: typeof STORED | null = null;
/** How many removals the admin confirmed: no other is sent. */
let confirmed = 0;
const removalsPosted = () =>
  opened.posted.filter((each) => each.action === 'delete').length;

const field = page.getByLabelText(en.t('admin.clients.logo.upload'));
const picture = page.getByRole('img', {
  name: en.t('admin.clients.logo.alt', { name: CLIENT.name }),
});
const dialog = page.getByRole('alertdialog', {
  name: en.t('admin.clients.logo.confirm-title'),
});
const REMOVE = en.t('admin.clients.logo.remove');

/** The row shows the logo the page knows of, or that there is none. */
const row = async () => {
  if (shown === null) {
    await says(NONE);
    await expect.element(picture).not.toBeInTheDocument();
    await expect.element(button(REMOVE)).not.toBeInTheDocument();
    return;
  }
  await says(DETAILS(shown));
  await expect
    .element(picture)
    .toHaveAttribute('src', `/clients/${CLIENT.id}/logo?v=${shown.sha256}`);
};
const alert = async () => {
  await row();
  await expect.element(page.getByRole('alert')).toHaveTextContent(message);
  await expect
    .element(field)
    .toHaveAccessibleDescription(
      expect.stringContaining(message) as unknown as string
    );
  await expect.element(field).toBeEnabled();
};
const waits = async () => {
  await says(en.t('admin.brand.logo.saving'));
  await expect.element(field).toBeDisabled();
  if (shown !== null) await expect.element(button(REMOVE)).toBeDisabled();
  await expect.element(page.getByRole('alert')).not.toBeInTheDocument();
};
const refuse = (
  status: number,
  code: string,
  says: string,
  refusal?: string
) => {
  message = says;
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
      message = next.refusal ?? '';
      await userEvent.upload(field, next.file);
    },
    REMOVE: () => press(REMOVE),
    CONFIRM: async () => {
      confirmed += 1;
      message = '';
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
      await expect.element(button(REMOVE)).toHaveFocus();
    },
    DONE: (from: string) => {
      shown = from === 'removing' ? null : UPLOADED;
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
    'FAIL.tooLarge': () =>
      refuse(413, 'content_too_large', en.t('admin.brand.logo.too-large')),
    'FAIL.refused': () =>
      refuse(
        404,
        'not_found',
        en.t('admin.brand.logo.refused', { errorCode: 'not_found' })
      ),
    'FAIL.unanswered': () => {
      message = en.t('admin.brand.logo.lost');
      opened.drop();
    },
  },
  states: {
    showing: async () => {
      await row();
      await expect.element(field).toBeEnabled();
      await expect.element(dialog).not.toBeInTheDocument();
      await expect.element(page.getByRole('alert')).not.toBeInTheDocument();
    },
    checkingFile: null,
    fileRefused: async () => {
      await alert();
      expect(opened.posted).toEqual([]);
    },
    uploading: async () => {
      await waits();
      expect(opened.posted.at(-1)).toMatchObject({
        action: 'put',
        ifMatch: shown === null ? '"none"' : `"${shown.sha256}"`,
        image: ONE_PIXEL_PNG,
      });
    },
    confirmingRemoval: async () => {
      await expect.element(dialog).toBeVisible();
      // The dialog hides the page behind it, where the error of the last change stays.
      const behind = page.getByRole('alert', { includeHidden: true });
      await (message === ''
        ? expect.element(behind).not.toBeInTheDocument()
        : expect.element(behind).toHaveTextContent(message));
      expect(removalsPosted()).toBe(confirmed);
    },
    removing: async () => {
      await expect.element(dialog).not.toBeInTheDocument();
      await waits();
      expect(removalsPosted()).toBe(confirmed);
    },
    notMade: alert,
    saved: async () => {
      await row();
      await says(en.t('admin.brand.logo.saved'));
      await saysNot(en.t('admin.brand.logo.saving'));
    },
    removed: async () => {
      await row();
      await says(en.t('admin.brand.logo.removed'));
      // Its button is gone: the focus is on the field that takes the next logo.
      await expect.element(field).toHaveFocus();
      await saysNot(en.t('admin.brand.logo.saving'));
    },
  },
};

/** The admin chooses another file, after one that did not do. */
const again = (file: string) =>
  ({ event: 'CHOOSE_FILE', then: { file } }) as const;

const WAYS: readonly Way[] = [
  {
    what: 'files that are no PNG, by their type and by their bytes, one too large, then a PNG',
    given: { file: 'notPng' },
    events: [
      'CHOOSE_FILE',
      again('notPng'),
      again('tooLarge'),
      again('png'),
      'DONE',
    ],
    ends: 'saved',
  },
  {
    what: 'an image the admin API refuses, one it finds too large, and a logo changed meanwhile',
    given: { stored: 'some' },
    events: [
      'CHOOSE_FILE',
      'FAIL.imageRefused',
      again('png'),
      'FAIL.tooLarge',
      again('png'),
      'FAIL.changed',
      again('png'),
      'DONE',
    ],
    ends: 'saved',
  },
  {
    what: 'an upload refused, then one nobody answered',
    events: ['CHOOSE_FILE', 'FAIL.refused', again('png'), 'FAIL.unanswered'],
    ends: 'notMade',
  },
  {
    what: 'a removal cancelled, then confirmed',
    given: { stored: 'some' },
    events: ['REMOVE', 'CANCEL', 'REMOVE', 'CONFIRM', 'DONE'],
    ends: 'removed',
  },
  {
    what: 'a removal refused, cancelled the next time with its error kept, then one nobody answered',
    given: { stored: 'some' },
    events: [
      ...['REMOVE', 'CONFIRM', 'FAIL.refused', 'REMOVE', 'CANCEL'],
      ...['REMOVE', 'CONFIRM', 'FAIL.unanswered'],
    ],
    ends: 'notMade',
  },
  {
    what: 'a removal cancelled after a file that cannot be a logo, whose error stays, then confirmed',
    given: { stored: 'some', file: 'tooLarge' },
    events: ['CHOOSE_FILE', 'REMOVE', 'CANCEL', 'REMOVE', 'CONFIRM', 'DONE'],
    ends: 'removed',
  },
];

const OUTCOMES: Readonly<Record<string, string>> = {
  saved: 'saved: the row shows the logo as the admin API stored it',
  removed: 'removed: the row says the client has no logo',
};

// outside replay: a file the page refuses, a refusal, and a logo to remove, which no client of the fake realm has
describe('the logo of a client, step by step', () => {
  it.each(WAYS)('$what', ({ given, events, ends }) =>
    walk({ from: 'showing', given, events, ends }, async (path) => {
      shown = path.given['stored'] === 'some' ? STORED : null;
      confirmed = 0;
      message = '';
      const asked = events.flatMap((event) =>
        typeof event === 'string' ? [] : [String(event.then['file'])]
      );
      const turn = new Map<string, number>();
      files = [String(path.given['file']), ...asked].map((file) => {
        const kinds = FILES[file] ?? [];
        const at = turn.get(file) ?? 0;
        turn.set(file, at + 1);
        return kinds[at % kinds.length] as (typeof files)[number];
      });
      opened = await openClientPage('settings', {
        logo: { kind: 'shown', logo: shown },
      });
      await steps.states.showing();
      await walkPage(path, steps);
      return { body: { outcome: OUTCOMES[ends] ?? ends } };
    })
  );
});
