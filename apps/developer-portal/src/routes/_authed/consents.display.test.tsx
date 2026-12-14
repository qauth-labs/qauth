// @vitest-environment jsdom
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { Consent, ConsentClient } from '../../server/auth-server-client';

/**
 * How `/consents` names each app (#915): by what the auth server verified,
 * the way the consent screen does (ADR-019 Decision 6, #593). A name the app
 * declared about itself shows only in its own labelled line, never as the
 * app's identity, whatever it imitates or holds.
 */

const { listConsentsFn, revokeConsentFn } = vi.hoisted(() => ({
  listConsentsFn: vi.fn(),
  revokeConsentFn: vi.fn(),
}));

vi.mock('../../server/actions/consents', () => ({ listConsentsFn, revokeConsentFn }));

vi.mock('@tanstack/react-router', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@tanstack/react-router')>();
  return { ...actual, useRouter: vi.fn(() => ({ navigate: vi.fn() })) };
});

import { Route } from './consents';

const PageComponent = Route.options.component as NonNullable<typeof Route.options.component>;

(globalThis as unknown as { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let container: HTMLDivElement;
let root: Root;

beforeEach(() => {
  container = document.createElement('div');
  document.body.appendChild(container);
  root = createRoot(container);
});

afterEach(() => {
  act(() => root.unmount());
  container.remove();
  vi.clearAllMocks();
});

function consent(clientId: string, client: ConsentClient): Consent {
  return {
    id: '11111111-1111-4111-8111-111111111111',
    clientId,
    client,
    scopes: ['openid'],
    grantedAt: 1_700_000_000_000,
  };
}

/** Render the page with `consents` listed, and let its list load settle. */
async function renderPage(consents: Consent[]): Promise<HTMLLIElement> {
  listConsentsFn.mockResolvedValue({ ok: true, data: { consents } });
  await act(async () => {
    root.render(<PageComponent />);
  });
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
  const card = container.querySelector('li');
  expect(card).not.toBeNull();
  return card as HTMLLIElement;
}

/** The text of `card` outside its labelled declared-name line. */
function textOutsideDeclaredLine(card: HTMLElement): string {
  const copy = card.cloneNode(true) as HTMLElement;
  copy.querySelector('[data-declared-name]')?.remove();
  return copy.textContent ?? '';
}

/** Bidirectional embeddings, overrides and isolates. */
const BIDI_CONTROLS = /[‪-‮⁦-⁩]/u;

describe('the /consents page names each app by the display rules (#915)', () => {
  it('shows a declared name with bidi controls that imitates a verified domain only in the labelled declared line', async () => {
    const card = await renderPage([
      consent('01890f4e-7a3b-7c1d-8e2f-000000000001', {
        kind: 'unverified',
        // An isolate that would turn the line right-to-left around a name
        // that imitates another app's verified domain.
        declaredName: '⁧notes.example.com⁩',
        newClient: true,
      }),
    ]);

    expect(card.querySelector('[data-client-lead]')?.textContent).toBe('Unverified app');
    const declared = card.querySelector('[data-declared-name]');
    expect(declared?.textContent).toBe(
      'Name declared by the app: \\u{2067}notes.example.com\\u{2069}'
    );
    expect(declared?.querySelector('bdi')?.textContent).toBe(
      '\\u{2067}notes.example.com\\u{2069}'
    );
    expect(textOutsideDeclaredLine(card)).not.toContain('notes.example.com');
    expect(card.textContent ?? '').not.toMatch(BIDI_CONTROLS);
    expect(card.querySelector('[data-new-client]')).not.toBeNull();
  });

  it('leads with the verified host, and shows the lookalike name it declares only as declared', async () => {
    const card = await renderPage([
      consent('https://notes.exampie.com/client.json', {
        kind: 'cimd',
        verifiedDomain: {
          host: 'notes.exampie.com',
          registrableDomain: 'exampie.com',
          sharedHosting: false,
        },
        declaredName: 'notes.example.com',
        newClient: false,
      }),
    ]);

    const lead = card.querySelector('[data-client-lead]');
    expect(lead?.getAttribute('data-client-lead')).toBe('verified');
    expect(lead?.textContent).toBe('notes.exampie.com');
    expect(lead?.querySelector('strong')?.textContent).toBe('exampie.com');
    expect(card.textContent).toContain('The app’s details are published at this address.');
    expect(card.querySelector('[data-declared-name]')?.textContent).toBe(
      'Name declared by the app: notes.example.com'
    );
    expect(textOutsideDeclaredLine(card)).not.toContain('notes.example.com');
    expect(card.querySelector('[data-new-client]')).toBeNull();
  });

  it('flags a verified host under a shared-hosting suffix', async () => {
    const card = await renderPage([
      consent('notes', {
        kind: 'admin_registered',
        verifiedDomain: {
          host: 'alice.eu.org',
          registrableDomain: 'alice.eu.org',
          sharedHosting: true,
        },
        newClient: false,
      }),
    ]);

    expect(card.querySelector('[data-client-lead]')?.textContent).toBe('alice.eu.org');
    expect(card.textContent).toContain('Verified by the operator of this server.');
    expect(card.querySelector('[data-shared-hosting]')).not.toBeNull();
    expect(card.querySelector('[data-declared-name]')).toBeNull();
  });

  it('claims nothing for a verified kind the answer gives no domain for', async () => {
    const card = await renderPage([
      consent('https://notes.example.com/client.json', {
        kind: 'cimd',
        declaredName: 'Notes',
        newClient: false,
      }),
    ]);

    expect(card.querySelector('[data-client-lead]')?.textContent).toBe('Unverified app');
    expect(card.textContent).toContain('This server could not verify who runs this app.');
  });
});
