import type { FastifyReply, FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import { testPolicyStore } from '../../testing/realm-policies';
import { testRealm } from '../../testing/request-realm';
import {
  ceremonyErrorPageOf,
  ceremonyErrorPageUrl,
  refusalReasonOf,
  sendAuthorizationRefusal,
  sendToCeremonyErrorPage,
  withRefusalReason,
} from './ceremony-error-page';

/**
 * THE CEREMONY APP'S ERROR PAGE (#1106): the realm's `ceremonyApp.errorPage`
 * policy, and the URL the auth server sends the browser to for an ending
 * that leaves no interaction: on the realm's issuer, with `code`, the
 * request's id as `trace_id`, and a logout's facts.
 */

const REALM = testRealm({ id: '44444444-4444-4444-8444-444444444444' });

function requestWithId(id: string): FastifyRequest {
  return { id, realm: REALM } as unknown as FastifyRequest;
}

describe('ceremonyErrorPageOf (#1106)', () => {
  it("reads the realm's policy, none by default", () => {
    expect(
      ceremonyErrorPageOf({ policyStore: testPolicyStore() } as never, REALM)
    ).toBeNull();
    const store = testPolicyStore(
      {},
      { ceremonyApp: { errorPage: '/ui/error' } }
    );
    expect(ceremonyErrorPageOf({ policyStore: store } as never, REALM)).toBe(
      '/ui/error'
    );
    expect(store.ofRealm).toHaveBeenCalledWith(REALM);
  });
});

describe('ceremonyErrorPageUrl (#1106)', () => {
  it("builds the page's URL on the realm's issuer, with the code and the request's id", () => {
    const url = new URL(
      ceremonyErrorPageUrl(
        requestWithId('9b2c4f1e-trace'),
        '/ui/error',
        'interaction_expired'
      )
    );
    expect(url.origin + url.pathname).toBe(`${REALM.issuer}/ui/error`);
    expect([...url.searchParams]).toEqual([
      ['code', 'interaction_expired'],
      ['trace_id', '9b2c4f1e-trace'],
    ]);
  });

  it("adds a logout's facts, the host as text", () => {
    const url = new URL(
      ceremonyErrorPageUrl(
        requestWithId('req-1'),
        '/ui/a/b',
        'logout_finished',
        {
          signedOut: true,
          host: 'notes.example.com',
        }
      )
    );
    expect(url.pathname).toBe('/ui/a/b');
    expect([...url.searchParams]).toEqual([
      ['code', 'logout_finished'],
      ['trace_id', 'req-1'],
      ['signed_out', 'true'],
      ['host', 'notes.example.com'],
    ]);
    expect(
      new URL(
        ceremonyErrorPageUrl(
          requestWithId('req-2'),
          '/ui/error',
          'logout_finished',
          {
            signedOut: false,
          }
        )
      ).searchParams.get('signed_out')
    ).toBe('false');
  });

  it('adds whether an admin enrolment stored its passkey (#621)', () => {
    for (const enrolled of [true, false]) {
      const url = new URL(
        ceremonyErrorPageUrl(
          requestWithId('req-4'),
          '/ui/error',
          'admin_enrolment_finished',
          {
            enrolled,
          }
        )
      );
      expect([...url.searchParams]).toEqual([
        ['code', 'admin_enrolment_finished'],
        ['trace_id', 'req-4'],
        ['enrolled', String(enrolled)],
      ]);
    }
  });

  it('leaves out a request id a trace_id cannot carry', () => {
    for (const id of ['x'.repeat(129), 'has space', 'quote"d', 'é']) {
      const url = new URL(
        ceremonyErrorPageUrl(requestWithId(id), '/ui/error', 'logout_refused')
      );
      expect([...url.searchParams], id).toEqual([['code', 'logout_refused']]);
    }
  });
});

describe('sendToCeremonyErrorPage (#1106)', () => {
  it('answers 303 to the page, with nothing to cache', () => {
    const reply = { header: vi.fn(), redirect: vi.fn() };
    reply.header.mockReturnValue(reply);
    sendToCeremonyErrorPage(
      requestWithId('req-3'),
      reply as unknown as FastifyReply,
      '/ui/error',
      'interaction_expired'
    );
    expect(reply.header).toHaveBeenCalledWith('Cache-Control', 'no-store');
    expect(reply.redirect).toHaveBeenCalledWith(
      `${REALM.issuer}/ui/error?code=interaction_expired&trace_id=req-3`,
      303
    );
  });
});

describe('ceremonyErrorPageUrl — the facts of #708', () => {
  it('adds accounts=all to a logout of every account, and the reason of a refused request', () => {
    const all = new URL(
      ceremonyErrorPageUrl(
        requestWithId('req-4'),
        '/ui/error',
        'logout_finished',
        {
          signedOut: true,
          accounts: 'all',
        }
      )
    );
    expect([...all.searchParams]).toEqual([
      ['code', 'logout_finished'],
      ['trace_id', 'req-4'],
      ['signed_out', 'true'],
      ['accounts', 'all'],
    ]);
    const refused = new URL(
      ceremonyErrorPageUrl(
        requestWithId('req-5'),
        '/ui/error',
        'authorization_refused',
        {
          reason: 'request',
        }
      )
    );
    expect([...refused.searchParams]).toEqual([
      ['code', 'authorization_refused'],
      ['trace_id', 'req-5'],
      ['reason', 'request'],
    ]);
  });
});

describe('withRefusalReason and refusalReasonOf (#708)', () => {
  it('marks an error with its reason and leaves it otherwise as it was', () => {
    const error = new Error('invalid_request');
    expect(refusalReasonOf(error)).toBeUndefined();
    expect(withRefusalReason(error, 'client')).toBe(error);
    expect(refusalReasonOf(error)).toBe('client');
    // The mark is no member the error serialises or lists.
    expect(Object.keys(error)).toEqual([]);
    expect(JSON.stringify(error)).toBe('{}');
  });

  it('reads no reason off anything but a marked error', () => {
    for (const value of [undefined, null, 'client', 42, { reason: 'client' }]) {
      expect(refusalReasonOf(value)).toBeUndefined();
    }
  });
});

describe('sendAuthorizationRefusal (#708)', () => {
  function from(errorPage: string | null) {
    return {
      policyStore: testPolicyStore({}, { ceremonyApp: { errorPage } }),
    } as never;
  }

  function reply() {
    const sent = { header: vi.fn(), redirect: vi.fn() };
    sent.header.mockReturnValue(sent);
    return sent;
  }

  it("answers a marked refusal 303 to the realm's error page with its reason", () => {
    const sent = reply();
    sendAuthorizationRefusal(
      from('/ui/error'),
      requestWithId('req-6'),
      sent as unknown as FastifyReply,
      withRefusalReason(new Error('x'), 'client')
    );
    expect(sent.header).toHaveBeenCalledWith('Cache-Control', 'no-store');
    expect(sent.redirect).toHaveBeenCalledWith(
      `${REALM.issuer}/ui/error?code=authorization_refused&trace_id=req-6&reason=client`,
      303
    );
  });

  it('throws an unmarked error, or any error in a realm that names no page', () => {
    const unmarked = new Error('server_error');
    expect(() =>
      sendAuthorizationRefusal(
        from('/ui/error'),
        requestWithId('r'),
        reply() as never,
        unmarked
      )
    ).toThrow(unmarked);
    const marked = withRefusalReason(new Error('invalid_request'), 'request');
    const sent = reply();
    expect(() =>
      sendAuthorizationRefusal(
        from(null),
        requestWithId('r'),
        sent as never,
        marked
      )
    ).toThrow(marked);
    expect(sent.redirect).not.toHaveBeenCalled();
  });
});
