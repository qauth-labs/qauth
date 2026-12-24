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
  newClientBodyOf,
  type NewClientDraft,
  newClientProblemsOf,
  offeredGrants,
  settingsDraftOf,
  settingsPatchOf,
  settingsProblemsOf,
  useClientFieldLabel,
  withFirstPartyProfile,
} from './clients';
import { StepUpOutcome } from './step-up';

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
  signInPolicy: null,
  createdAt: '2026-11-05T08:00:00.000Z',
  updatedAt: '2026-11-05T08:00:00.000Z',
  lastUsedAt: null,
};

const LIMITS: RealmClientLimits = {
  ceiling: 'development',
  accessTokenLifespanSeconds: 900,
  developmentAccessTokenLifespanSeconds: 3_600,
  refreshTokenLifespanSeconds: 86_400,
  signIn: {
    methods: ['password', 'passkey', 'wallet', 'upstream'],
    mfa: 'off',
    passkeyFirst: true,
    stepUp: { freshSignInSeconds: 120 },
  },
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

  it('sends the code response type with the authorization code grant, both ways', () => {
    const draft = accessDraftOf(CLIENT);
    // A machine client: the code flow, and with it its response type, taken away.
    expect(accessPatchOf(CLIENT, { ...draft, grantTypes: ['client_credentials'] })).toEqual({
      grantTypes: ['client_credentials'],
      responseTypes: [],
    });
    // And given back to a client that has neither.
    const machine: AdminSchemas.AdminClient = {
      ...CLIENT,
      grantTypes: ['client_credentials'],
      responseTypes: [],
    };
    expect(
      accessPatchOf(machine, {
        ...accessDraftOf(machine),
        grantTypes: ['authorization_code', 'client_credentials'],
      })
    ).toEqual({
      grantTypes: ['authorization_code', 'client_credentials'],
      responseTypes: ['code'],
    });
  });

  it('sends a first-party native app’s policy with its profile and reason', () => {
    expect(
      accessPatchOf(CLIENT, {
        ...withFirstPartyProfile(accessDraftOf(CLIENT), 'native_backend'),
        firstPartyReason: ' Our own app ',
        flows: ['register', 'login'],
      })
    ).toEqual({
      dpopBoundAccessTokens: true,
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

describe('DPoP and the first-party profile (#716)', () => {
  it('ticks DPoP for a native app’s backend, and says so when the admin unticks it', () => {
    const native = withFirstPartyProfile(accessDraftOf(CLIENT), 'native_backend');
    expect(native.dpopBoundAccessTokens).toBe(true);
    // Named although the client holds the same value: the server's default is on.
    expect(accessPatchOf(CLIENT, { ...native, dpopBoundAccessTokens: false })).toMatchObject({
      firstPartyProfile: 'native_backend',
      dpopBoundAccessTokens: false,
    });
  });

  it('leaves DPoP as it is for any other profile, and for a client that has the profile', () => {
    const draft = accessDraftOf(CLIENT);
    expect(withFirstPartyProfile(draft, 'web_redirect').dpopBoundAccessTokens).toBe(false);
    const native = { ...draft, firstPartyProfile: 'native_backend' };
    expect(withFirstPartyProfile(native, 'native_backend').dpopBoundAccessTokens).toBe(false);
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

describe('the full new-client form', () => {
  const draft: NewClientDraft = {
    name: ' Ledger ',
    description: '',
    tokenEndpointAuthMethod: 'client_secret_basic',
    grantTypes: ['authorization_code', 'refresh_token'],
    redirectUris: 'https://ledger.example.com/callback\nhttps://ledger.example.com/callback',
    scopes: 'openid profile',
    environment: 'production',
    jwksUri: 'https://stray.example.com/jwks.json',
  };

  it('needs a name, a flow, and a key set for a client that signs its tokens', () => {
    expect(newClientProblemsOf(draft)).toEqual({});
    expect(newClientProblemsOf({ ...draft, name: ' ', grantTypes: [] })).toEqual({
      name: { kind: 'required' },
      grantTypes: { kind: 'required' },
    });
    expect(
      newClientProblemsOf({ ...draft, tokenEndpointAuthMethod: 'private_key_jwt', jwksUri: ' ' })
    ).toEqual({ jwksUri: { kind: 'required' } });
  });

  it('creates with the code response type beside its grant, and a key set only with its method', () => {
    expect(newClientBodyOf(draft)).toEqual({
      name: 'Ledger',
      tokenEndpointAuthMethod: 'client_secret_basic',
      grantTypes: ['authorization_code', 'refresh_token'],
      responseTypes: ['code'],
      redirectUris: ['https://ledger.example.com/callback'],
      scopes: ['openid', 'profile'],
      environment: 'production',
    });
    expect(
      newClientBodyOf({
        ...draft,
        tokenEndpointAuthMethod: 'private_key_jwt',
        grantTypes: ['client_credentials'],
      })
    ).toMatchObject({
      jwksUri: 'https://stray.example.com/jwks.json',
      grantTypes: ['client_credentials'],
      responseTypes: [],
    });
  });
});

describe('a refused change', () => {
  it('lists the fields the admin API named, by their names where the page has them', () => {
    function Refusal() {
      const label = useClientFieldLabel();
      return (
        <StepUpOutcome
          result={{
            kind: 'refused',
            status: 422,
            code: 'unprocessable_content',
            issues: [
              { pointer: '/notAField', message: 'is not a member of a client' },
              { pointer: '/redirectUris', message: 'a redirect URI must be absolute' },
            ],
          }}
          labelOf={(pointer) => label(pointer.split('/')[1] ?? '')}
        />
      );
    }
    const container = render(<Refusal />);
    const items = [...container.querySelectorAll('[data-refusal-issues] li')].map(
      (item) => item.textContent
    );
    expect(items).toEqual([
      '/notAField is not a member of a client',
      `${en.t('admin.clients.field.redirect-uris')} a redirect URI must be absolute`,
    ]);
  });
});
