import { readFileSync } from 'node:fs';
import type { AddressInfo } from 'node:net';

import {
  ERROR_PAGE_CODES,
  STEPS,
} from '@qauth-labs/shared-interaction-contract';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';

import { createInteractionStub } from '../checks/interaction-stub.mts';
import {
  CEREMONY_ERROR_KINDS,
  type CeremonyErrorKind,
  errorText,
} from './components/ceremony-error';
import { SCREENS } from './screens/registry';
import { createTestApp } from './testing/render';

vi.mock('./enhance/scripts', () => {
  const script = (name: string) => `/ui/assets/${name}-T3sTHa5h.js`;
  return {
    THEME_SCRIPT_URL: script('theme'),
    SIGN_IN_SCRIPT_URL: script('sign-in'),
    CHALLENGE_SCRIPT_URL: script('challenge'),
    HOSTED_CHALLENGE_SCRIPT_URL: script('hosted-challenge'),
    CHALLENGE_FRAME_SCRIPT_URL: script('challenge-frame'),
    RESEND_SCRIPT_URL: script('resend'),
    SIGN_OUT_SCRIPT_URL: script('sign-out'),
    SELECT_ACCOUNT_SCRIPT_URL: script('select-account'),
    COPY_SCRIPT_URL: script('copy'),
    RECOVERY_CODES_SCRIPT_URL: script('recovery-codes'),
    PASSKEY_SCRIPT_URL: script('passkey'),
    PROFILE_SCRIPT_URL: script('profile'),
    WALLET_SCRIPT_URL: script('wallet'),
    APPROVAL_SCRIPT_URL: script('approval'),
    ADMIN_ENROLMENT_SCRIPT_URL: script('admin-enrolment'),
    DEVICE_CODE_SCRIPT_URL: script('device-code'),
    CONSENT_SCRIPT_URL: script('consent'),
    DEVICE_CONFIRM_SCRIPT_URL: script('device-confirm'),
  };
});

/**
 * The state gallery (#709): the ceremony app's pages in
 * `apps/ui-checks/pages.json`, which CI's `ui-checks` job opens in a browser
 * against the stub Interaction API. These tests render each of them from the
 * same stub and hold the list complete: every step of the contract with each
 * of its errors, and every error page.
 */
interface RegisteredPage {
  readonly id: string;
  readonly path: string;
  readonly states?: readonly {
    readonly name: string;
    readonly path: string;
    readonly status?: number;
  }[];
}

/** What one page of the gallery shows. */
interface Shown {
  readonly id: string;
  readonly path: string;
  readonly html: string;
  readonly status: number;
  /** The status `pages.json` says it answers. */
  readonly expected: number;
  /** The step read behind it, when the stub answered one. */
  readonly read?: { readonly step: string; readonly error?: string };
  /** The error page it is, if it is one. */
  readonly kind?: CeremonyErrorKind;
}

/**
 * The error pages the gallery cannot reach by URL: one answers a request that
 * carries a QAuth cookie, which the proxy (and the checks' front) strips, the
 * other a page another site opened once its count is spent.
 * `routes/pages.test.ts` renders both.
 */
const NOT_IN_GALLERY: readonly CeremonyErrorKind[] = [
  'qauth-cookie',
  'other-site',
];

const realFetch = globalThis.fetch;
const stub = createInteractionStub();
const gallery: Shown[] = [];

/** The error page `html` is: the one whose text it shows, whole. */
function kindOf(html: string): CeremonyErrorKind | undefined {
  const { t } = translatorFor('en');
  return CEREMONY_ERROR_KINDS.find((kind) => {
    // The signed-out page with the app's host has its own description; its title is its alone.
    const { title, description, action } = errorText(t, kind);
    return (
      html.includes(`<title>${title}</title>`) &&
      html.includes(action) &&
      (kind === 'signed-out' || html.includes(description))
    );
  });
}

beforeAll(async () => {
  await new Promise<void>((resolve) => stub.listen(0, '127.0.0.1', resolve));
  const { port } = stub.address() as AddressInfo;
  const file = JSON.parse(
    readFileSync(new URL('../../ui-checks/pages.json', import.meta.url), 'utf8')
  ) as { apps: { project: string; pages: RegisteredPage[] }[] };
  const pages =
    file.apps.find((app) => app.project === 'ceremony-app')?.pages ?? [];
  for (const page of pages) {
    for (const state of [
      { name: 'default', path: page.path },
      ...(page.states ?? []),
    ]) {
      let read: Shown['read'];
      const app = createTestApp(async (request) => {
        const answer = await realFetch(
          new URL(new URL(request.url).pathname, `http://127.0.0.1:${port}`)
        );
        if (answer.ok) read = (await answer.clone().json()) as Shown['read'];
        return answer;
      });
      const response = await app.fetch(state.path.replace(/#.*$/, ''));
      const html = await response.text();
      const kind = kindOf(html);
      gallery.push({
        id: `${page.id}/${state.name}`,
        path: state.path,
        html,
        status: response.status,
        expected: ('status' in state ? state.status : undefined) ?? 200,
        ...(read === undefined ? {} : { read }),
        ...(kind === undefined ? {} : { kind }),
      });
    }
  }
}, 60_000);

afterAll(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  stub.close();
  stub.closeAllConnections();
});

describe('the state gallery', () => {
  it('shows every step that has a screen, in its own state and with each of its errors', () => {
    const wanted = STEPS.filter((step) => SCREENS.has(step.urn)).flatMap(
      (step) => [
        step.urn,
        ...step.errors.map((error) => `${step.urn} ${error}`),
      ]
    );
    const shown = new Set(
      gallery
        .filter(({ kind }) => kind === undefined)
        .flatMap(({ read }) =>
          read === undefined
            ? []
            : [
                read.step,
                ...(read.error === undefined
                  ? []
                  : [`${read.step} ${read.error}`]),
              ]
        )
    );
    expect(wanted.length).toBeGreaterThan(0);
    expect(wanted.filter((state) => !shown.has(state))).toEqual([]);
  });

  it('shows the error of a step whose read carries one, with its trace id', () => {
    const silent = gallery
      .filter(({ read }) => read?.error !== undefined)
      .filter(
        ({ html }) => !html.includes('role="alert"') || !/trace id/i.test(html)
      );
    expect(silent.map(({ id }) => id)).toEqual([]);
  });

  it('shows every error page', () => {
    const shown = new Set(gallery.map(({ kind }) => kind));
    expect(CEREMONY_ERROR_KINDS.filter((kind) => !shown.has(kind))).toEqual(
      NOT_IN_GALLERY
    );
  });

  it('shows the error page for every code the contract has, none as the general page', () => {
    const query = (path: string) =>
      new URL(path, 'http://gallery.test').searchParams;
    const codes = gallery
      .filter(
        ({ path, kind }) =>
          path.startsWith('/ui/error?') && kind !== 'nothing-to-continue'
      )
      .map(({ path }) => query(path).get('code'));
    expect(
      Object.keys(ERROR_PAGE_CODES).filter((code) => !codes.includes(code))
    ).toEqual([]);
  });

  it('answers each page with the status it is registered with', () => {
    expect(
      gallery
        .filter(({ status, expected }) => status !== expected)
        .map(({ id, status }) => `${id} answered ${status}`)
    ).toEqual([]);
  });
});
