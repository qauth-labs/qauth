// @vitest-environment jsdom
import type { AdminSchemas } from '@qauth-labs/admin';
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { act, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { RealmClientLimits } from '../server/clients';
import {
  accessDraftOf,
  accessPatchOf,
  CLIENT_FIELD_DOCS,
  ClientAccessForm,
  ClientSettingsForm,
  httpsHref,
  keysDraftOf,
  keysPatchOf,
  offeredGrants,
  settingsDraftOf,
  settingsPatchOf,
  settingsProblemsOf,
} from './clients';

/**
 * THE CLIENT FORMS (#701): what each tab's form sends, and what it refuses
 * before it asks the admin API anything.
 */

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

afterEach(() => {
  document.body.innerHTML = '';
});

const en = translatorFor('en');

const DEVICE = 'urn:ietf:params:oauth:grant-type:device_code';
const ID_JAG = 'urn:ietf:params:oauth:grant-type:jwt-bearer';

const CLIENT: AdminSchemas.AdminClient = {
  id: 'c1000000-0000-4000-8000-000000000001',
  client_id: 'docs-app',
  name: 'Documentation',
  description: null,
  developerId: null,
  provisionedByOperator: true,
  dynamicallyRegistered: false,
  metadataDocument: null,
  enabled: true,
  suspended: false,
  suspendedAt: null,
  redirectUris: ['https://docs.example.com/callback'],
  postLogoutRedirectUris: [],
  backchannelLogoutUri: null,
  backchannelLogoutUriSource: null,
  backchannelLogoutSessionRequired: false,
  scopes: ['openid', 'profile'],
  clientCredentialsScopes: null,
  grantTypes: ['authorization_code', 'refresh_token'],
  responseTypes: ['code'],
  tokenEndpointAuthMethod: 'client_secret_basic',
  jwks: null,
  jwksUri: null,
  requirePkce: true,
  dpopBoundAccessTokens: false,
  environment: 'production',
  isAgent: false,
  maxAgentMode: null,
  verifiedDomain: null,
  firstPartyProfile: null,
  firstPartyPolicy: null,
  firstPartyReason: null,
  accessTokenLifespanSeconds: null,
  refreshTokenLifespanSeconds: null,
  introspectionRateLimit: null,
  idTokenSignedResponseAlg: null,
  createdAt: '2026-11-05T08:00:00.000Z',
  updatedAt: '2026-11-05T08:00:00.000Z',
  lastUsedAt: null,
};

const LIMITS: RealmClientLimits = {
  ceiling: 'development',
  accessTokenLifespanSeconds: 900,
  developmentAccessTokenLifespanSeconds: 3_600,
  refreshTokenLifespanSeconds: 86_400,
};

function render(node: ReactNode) {
  const container = document.createElement('div');
  document.body.append(container);
  const root = createRoot(container);
  act(() => {
    root.render(<I18nProvider locale="en">{node}</I18nProvider>);
  });
  return container;
}

/** Type `value` into the input React renders: its native setter, then an input event. */
function type(input: HTMLInputElement | HTMLTextAreaElement, value: string) {
  const prototype =
    input instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : HTMLInputElement.prototype;
  act(() => {
    Object.getOwnPropertyDescriptor(prototype, 'value')?.set?.call(input, value);
    input.dispatchEvent(new Event('input', { bubbles: true }));
  });
}

function select(element: HTMLSelectElement, value: string) {
  act(() => {
    Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')?.set?.call(
      element,
      value
    );
    element.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

const fieldOf = (container: HTMLElement, label: string) => {
  const found = [...container.querySelectorAll('label')].find(
    (candidate) => candidate.textContent?.trim() === label
  );
  const id = found?.getAttribute('for');
  expect(id, label).toBeTruthy();
  return container.querySelector(`#${CSS.escape(id as string)}`) as HTMLElement;
};

const review = (container: HTMLElement) => {
  const button = [...container.querySelectorAll('button')].find(
    (candidate) => candidate.textContent === en.t('admin.clients.review')
  ) as HTMLButtonElement;
  act(() => {
    button.click();
  });
};

describe('the Settings form', () => {
  it('blocks a token lifetime longer than the realm’s before anything is asked', () => {
    const onReview = vi.fn(() => true);
    const container = render(
      <ClientSettingsForm client={CLIENT} limits={LIMITS} locked={false} onReview={onReview} />
    );
    type(
      fieldOf(container, en.t('admin.clients.field.access-lifetime')) as HTMLInputElement,
      '1200'
    );
    review(container);
    expect(onReview).not.toHaveBeenCalled();
    expect(container.textContent).toContain(
      en.t('admin.clients.problem.longer-than-realm', { seconds: '900' })
    );
    expect(container.textContent).toContain(en.t('admin.clients.problem.summary'));
  });

  it('holds a development client to the realm’s development lifetime', () => {
    const onReview = vi.fn(() => true);
    const container = render(
      <ClientSettingsForm client={CLIENT} limits={LIMITS} locked={false} onReview={onReview} />
    );
    select(
      fieldOf(container, en.t('admin.clients.field.environment')) as HTMLSelectElement,
      'development'
    );
    type(
      fieldOf(container, en.t('admin.clients.field.access-lifetime')) as HTMLInputElement,
      '1200'
    );
    review(container);
    expect(onReview).toHaveBeenCalledWith({
      environment: 'development',
      accessTokenLifespanSeconds: 1200,
    });
  });

  it('blocks a refresh lifetime longer than the realm’s, and a lifetime that is no number', () => {
    expect(
      settingsProblemsOf(
        { ...settingsDraftOf(CLIENT), refreshTokenLifespanSeconds: '90000' },
        LIMITS
      )
    ).toEqual({ refreshTokenLifespanSeconds: { kind: 'longer-than-realm', seconds: 86_400 } });
    expect(
      settingsProblemsOf({ ...settingsDraftOf(CLIENT), accessTokenLifespanSeconds: '1.5' }, LIMITS)
    ).toEqual({ accessTokenLifespanSeconds: { kind: 'whole-number' } });
    expect(settingsProblemsOf({ ...settingsDraftOf(CLIENT), name: ' ' }, LIMITS)).toEqual({
      name: { kind: 'required' },
    });
    // Without the realm's limits, the lifetimes are the admin API's to check.
    expect(
      settingsProblemsOf({ ...settingsDraftOf(CLIENT), accessTokenLifespanSeconds: '1200' }, null)
    ).toEqual({});
  });

  it('sends only what changed, an emptied field as null', () => {
    const client = { ...CLIENT, description: 'Old', accessTokenLifespanSeconds: 600 };
    expect(settingsPatchOf(client, settingsDraftOf(client))).toEqual({});
    expect(
      settingsPatchOf(client, {
        ...settingsDraftOf(client),
        description: '',
        accessTokenLifespanSeconds: '',
        name: ' Docs ',
      })
    ).toEqual({ name: 'Docs', description: null, accessTokenLifespanSeconds: null });
  });

  it('gives every field an explanation and a docs.qauth.dev link', () => {
    for (const [field, docs] of Object.entries(CLIENT_FIELD_DOCS)) {
      expect(docs, field).toMatch(/^https:\/\/docs\.qauth\.dev\/\S+$/);
    }
    const container = render(
      <ClientSettingsForm client={CLIENT} limits={LIMITS} locked={false} onReview={() => true} />
    );
    const links = [...container.querySelectorAll('a[href^="https://docs.qauth.dev/"]')];
    expect(links.length).toBeGreaterThanOrEqual(10);
  });
});

describe('the Access form', () => {
  it('offers the device grant and ID-JAG only where the deployment advertises them', () => {
    const none = { deviceCode: false, idJag: false };
    expect(offeredGrants(CLIENT.grantTypes, none)).not.toContain(DEVICE);
    expect(offeredGrants(CLIENT.grantTypes, none)).not.toContain(ID_JAG);
    expect(offeredGrants(CLIENT.grantTypes, { deviceCode: true, idJag: false })).toContain(DEVICE);
    // A grant the client holds stays, so it can be taken away.
    expect(offeredGrants([...CLIENT.grantTypes, ID_JAG], none)).toContain(ID_JAG);
    const container = render(
      <ClientAccessForm client={CLIENT} grants={none} locked={false} onReview={() => true} />
    );
    expect(container.textContent).not.toContain(en.t('admin.clients.grant.device'));
  });

  it('sends a redirect URI added, each once, and nothing for an unchanged form', () => {
    const draft = accessDraftOf(CLIENT);
    expect(accessPatchOf(CLIENT, draft)).toEqual({});
    expect(
      accessPatchOf(CLIENT, {
        ...draft,
        redirectUris: `${draft.redirectUris}\n https://docs.example.com/other \nhttps://docs.example.com/other`,
      })
    ).toEqual({
      redirectUris: ['https://docs.example.com/callback', 'https://docs.example.com/other'],
    });
  });

  it('sends a first-party native app’s policy with its profile and reason', () => {
    expect(
      accessPatchOf(CLIENT, {
        ...accessDraftOf(CLIENT),
        firstPartyProfile: 'native_backend',
        firstPartyReason: ' Our own app ',
        flows: ['register', 'login'],
      })
    ).toEqual({
      firstPartyProfile: 'native_backend',
      firstPartyReason: 'Our own app',
      firstPartyPolicy: {
        flows: ['login', 'register'],
        emailCodeAfterPassword: false,
        pkceRequired: true,
      },
    });
  });
});

describe('the key form', () => {
  it('sends public keys, and refuses a key set with a private member', () => {
    const publicKey = { kty: 'OKP', crv: 'Ed25519', x: 'abc', kid: 'k1' };
    const draft = { ...keysDraftOf(CLIENT), tokenEndpointAuthMethod: 'private_key_jwt' as const };
    expect(keysPatchOf(CLIENT, { ...draft, jwks: JSON.stringify({ keys: [publicKey] }) })).toEqual({
      patch: { tokenEndpointAuthMethod: 'private_key_jwt', jwks: { keys: [publicKey] } },
    });
    expect(
      keysPatchOf(CLIENT, { ...draft, jwks: JSON.stringify({ keys: [{ ...publicKey, d: 'x' }] }) })
    ).toEqual({ problem: 'keys' });
  });
});

describe('the metadata document link', () => {
  it('links an https document only', () => {
    expect(httpsHref('https://agent.example.com/client.json')).toBe(
      'https://agent.example.com/client.json'
    );
    expect(httpsHref('javascript:alert(1)')).toBeUndefined();
    expect(httpsHref('http://agent.example.com/client.json')).toBeUndefined();
    expect(httpsHref('not a url')).toBeUndefined();
    expect(httpsHref(null)).toBeUndefined();
  });
});
