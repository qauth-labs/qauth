import { describe, expect, it } from 'vitest';

import { APP_TYPES } from '../client-wizard/app-types';
import {
  agentSnippet,
  browserSignInSnippet,
  createClientSnippet,
  machineTokenSnippet,
  nativeSettingsSnippet,
  protectApiSnippet,
  requireUpstreamSnippet,
  signInSnippet,
  snippetsFor,
  snippetsForApp,
} from './index';

describe('the empty states’ SDK snippets', () => {
  it('give each screen its snippets, each from the package it installs', () => {
    expect(snippetsFor('DEV-01').map((snippet) => snippet.id)).toEqual([
      'sign-in',
      'protect-api',
    ]);
    expect(snippetsFor('ADM-16').map((snippet) => snippet.id)).toEqual([
      'create-client',
      'sign-in',
    ]);
    expect(snippetsFor('UPS-07').map((snippet) => snippet.id)).toEqual([
      'require-upstream',
    ]);
    for (const screen of ['DEV-01', 'ADM-16', 'UPS-07'] as const) {
      for (const snippet of snippetsFor(screen)) {
        expect(snippet.install).toBe(`npm install ${snippet.packageName}`);
        expect(snippet.code).toContain(`from '${snippet.packageName}`);
        expect(snippet.guide.startsWith('https://docs.qauth.dev/')).toBe(true);
      }
    }
  });

  it('fill in what the console knows, and a placeholder for the rest', () => {
    const snippet = signInSnippet({
      issuer: 'https://id.acme.test',
      clientId: 'notes-web',
    });
    expect(snippet.code).toContain("issuer: 'https://id.acme.test',");
    expect(snippet.code).toContain("clientId: 'notes-web',");
    expect(signInSnippet().code).toContain("clientId: 'your-client-id',");
    expect(createClientSnippet({ realmId: 'r-1' }).code).toContain(
      "const realmId = 'r-1';"
    );
    expect(
      requireUpstreamSnippet({ providerType: 'oidc_acme' }).code
    ).toContain("!== 'oidc_acme'");
  });

  it('write each value as a string literal that it cannot leave', () => {
    const code = protectApiSnippet({
      issuer: "https://x.test');\nprocess.exit(1);//",
    }).code;
    expect(code).toContain(
      "authorizationServer: 'https://x.test\\'); process.exit(1);//',"
    );
    expect(
      code.split('\n').filter((line) => line.startsWith('process.exit'))
    ).toEqual([]);
  });

  it('tell the reader that a BFF’s browser holds no token', () => {
    expect(signInSnippet().code).toContain('never an access or refresh token');
  });

  it('say that creating a client waits for a human approval', () => {
    const { code } = createClientSnippet();
    expect(code).toContain("outcome.kind === 'pendingApproval'");
    expect(code).toContain('waitForApproval');
  });
});

describe('the add-app wizard’s snippets (#603)', () => {
  it('give each answer the code for what it builds', () => {
    const ids = Object.fromEntries(
      APP_TYPES.map((type) => [
        type,
        snippetsForApp(type).map((snippet) => snippet.id),
      ])
    );
    expect(ids).toEqual({
      web: ['sign-in'],
      spa: ['browser-sign-in'],
      native: ['native-settings'],
      'mcp-server': ['protect-api'],
      agent: ['agent-delegation'],
      machine: ['machine-token'],
    });
    for (const type of APP_TYPES) {
      for (const snippet of snippetsForApp(type)) {
        expect(snippet.guide.startsWith('https://docs.qauth.dev/')).toBe(true);
        if (snippet.packageName !== undefined) {
          expect(snippet.install).toBe(`npm install ${snippet.packageName}`);
          expect(snippet.code).toContain(`from '${snippet.packageName}`);
        } else {
          expect(snippet.install).toBeUndefined();
        }
      }
    }
  });

  it('fill in the new client: its id, its first redirect URI as registered, and its scopes', () => {
    const values = {
      issuer: 'https://id.acme.test',
      clientId: 'notes-web',
      redirectUri: 'https://notes.acme.test/auth/callback',
      scopes: ['openid', 'email'],
    };
    const web = signInSnippet(values).code;
    expect(web).toContain("const ORIGIN = 'https://notes.acme.test';");
    expect(web).toContain(
      "redirectUri: 'https://notes.acme.test/auth/callback',"
    );
    expect(web).toContain("scopes: ['openid', 'email'],");
    const browser = browserSignInSnippet(values).code;
    expect(browser).toContain(
      "redirectUri: 'https://notes.acme.test/auth/callback',"
    );
    expect(browser).toContain("scopes: ['openid', 'email'],");
    const native = nativeSettingsSnippet({
      ...values,
      redirectUri: 'test.acme.notes:/cb',
    }).code;
    expect(native).toContain("redirectUri: 'test.acme.notes:/cb',");
    // The redirect URI exactly as registered: no slash added to a bare origin.
    expect(
      signInSnippet({ redirectUri: 'https://app.example.com' }).code
    ).toContain("redirectUri: 'https://app.example.com',");
  });

  it('authenticate as the client does, and with a secret only from the environment', () => {
    expect(signInSnippet({ authMethod: 'client_secret_post' }).code).toContain(
      "method: 'client_secret_post',"
    );
    const keyed = signInSnippet({ authMethod: 'private_key_jwt' }).code;
    expect(keyed).toContain("method: 'private_key_jwt',");
    expect(keyed).not.toContain('clientSecret');
    expect(
      keyed.startsWith("import { readFile } from 'node:fs/promises';")
    ).toBe(true);
    expect(machineTokenSnippet().code).toContain('authorization: `Basic');
    expect(
      machineTokenSnippet({ authMethod: 'client_secret_post' }).code
    ).toContain('client_secret: process.env.QAUTH_CLIENT_SECRET!');
    const assertion = machineTokenSnippet({
      authMethod: 'private_key_jwt',
    }).code;
    expect(assertion).toContain('.setAudience(ISSUER)');
    expect(assertion).not.toMatch(/client_secret|QAUTH_CLIENT_SECRET/);
  });

  it('give a machine client its own scopes, or none, and only the issuer’s own metadata', () => {
    for (const authMethod of [
      'client_secret_basic',
      'private_key_jwt',
    ] as const) {
      const unscoped = machineTokenSnippet({ authMethod }).code;
      expect(unscoped, authMethod).not.toMatch(/scope|notes:read/);
      // A new client's audience is its own id: a resource it was not given is invalid_target.
      expect(unscoped, authMethod).not.toMatch(/resource:|api\.example\.com/);
      // The secret, or the assertion, goes only where the issuer's own document says.
      expect(unscoped, authMethod).toContain(
        "if (metadata.issuer !== ISSUER) throw new Error('the discovery document names another issuer');"
      );
      expect(
        machineTokenSnippet({
          authMethod,
          scopes: ['notes:read', 'notes:write'],
        }).code
      ).toContain("'notes:read notes:write'");
    }
    expect(machineTokenSnippet({ scopes: ['notes:read'] }).code).toContain(
      "\n    scope: 'notes:read',\n"
    );
  });

  it('spell none of the words the portal’s checks take for its sign-in code in a bundle', () => {
    // apps/developer-portal/checks/serve.mts fails a run whose browser code holds them.
    for (const type of APP_TYPES) {
      for (const authMethod of [
        'none',
        'client_secret_basic',
        'client_secret_post',
        'private_key_jwt',
      ] as const) {
        for (const snippet of snippetsForApp(type, { authMethod })) {
          expect(snippet.code, `${type} ${authMethod}`).not.toMatch(
            /client_assertion|code_verifier|id_token_hint/
          );
        }
      }
    }
  });

  it('give a browser app the settings of the code flow with PKCE, and no secret', () => {
    const { code, guide } = browserSignInSnippet();
    expect(code).toContain("codeChallengeMethod: 'S256'");
    expect(code).toContain("responseType: 'code'");
    expect(code).not.toContain('localStorage.setItem');
    expect(code).not.toMatch(/client_secret|clientSecret/);
    expect(guide).toContain('#browser--javascript--authorization-code--pkce');
  });

  it('give an agent a signed key, DPoP and token exchange, never a secret', () => {
    const { code } = agentSnippet();
    expect(code).toContain("method: 'private_key_jwt',");
    expect(code).toContain('dpop: true');
    expect(code).not.toMatch(/clientSecret|QAUTH_CLIENT_SECRET/);
    // The exchange asks for no more than the sign-in holds: QAuth refuses a wider scope or a
    // resource outside the sign-in token's audience.
    expect(code).toContain('sessions.exchangeToken(session);');
    expect(code).not.toMatch(/resource:|notes:read/);
    const scoped = agentSnippet({
      scopes: ['openid', 'profile', 'notes:read'],
    }).code;
    expect(scoped).toContain("scopes: ['openid', 'profile', 'notes:read'],");
    expect(scoped).toContain(
      "sessions.exchangeToken(session, {\n    scope: ['notes:read'],\n  });"
    );
  });

  it('write the new values as string literals they cannot leave', () => {
    for (const type of APP_TYPES) {
      for (const snippet of snippetsForApp(type, {
        clientId: "x');\nprocess.exit(1);//",
        redirectUri: "https://a.example.com/'+alert(1)+'",
        scopes: ["'+alert(1)+'"],
      })) {
        expect(
          snippet.code
            .split('\n')
            .filter((line) => line.startsWith('process.exit'))
        ).toEqual([]);
        expect(snippet.code).not.toContain("'+alert(1)+'");
      }
    }
  });
});
