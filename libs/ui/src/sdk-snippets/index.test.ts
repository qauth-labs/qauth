import { describe, expect, it } from 'vitest';

import {
  createClientSnippet,
  protectApiSnippet,
  requireUpstreamSnippet,
  signInSnippet,
  snippetsFor,
} from './index';

describe('the empty states’ SDK snippets', () => {
  it('give each screen its snippets, each from the package it installs', () => {
    expect(snippetsFor('DEV-01').map((snippet) => snippet.id)).toEqual(['sign-in', 'protect-api']);
    expect(snippetsFor('ADM-16').map((snippet) => snippet.id)).toEqual([
      'create-client',
      'sign-in',
    ]);
    expect(snippetsFor('UPS-07').map((snippet) => snippet.id)).toEqual(['require-upstream']);
    for (const screen of ['DEV-01', 'ADM-16', 'UPS-07'] as const) {
      for (const snippet of snippetsFor(screen)) {
        expect(snippet.install).toBe(`npm install ${snippet.packageName}`);
        expect(snippet.code).toContain(`from '${snippet.packageName}`);
        expect(snippet.guide.startsWith('https://docs.qauth.dev/')).toBe(true);
      }
    }
  });

  it('fill in what the console knows, and a placeholder for the rest', () => {
    const snippet = signInSnippet({ issuer: 'https://id.acme.test', clientId: 'notes-web' });
    expect(snippet.code).toContain("issuer: 'https://id.acme.test',");
    expect(snippet.code).toContain("clientId: 'notes-web',");
    expect(signInSnippet().code).toContain("clientId: 'your-client-id',");
    expect(createClientSnippet({ realmId: 'r-1' }).code).toContain("const realmId = 'r-1';");
    expect(requireUpstreamSnippet({ providerType: 'oidc_acme' }).code).toContain("!== 'oidc_acme'");
  });

  it('write each value as a string literal that it cannot leave', () => {
    const code = protectApiSnippet({ issuer: "https://x.test');\nprocess.exit(1);//" }).code;
    expect(code).toContain("authorizationServer: 'https://x.test\\'); process.exit(1);//',");
    expect(code.split('\n').filter((line) => line.startsWith('process.exit'))).toEqual([]);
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
