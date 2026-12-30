import { describe, expect, it } from 'vitest';

import {
  elevatedScopes,
  evaluateStepUp,
  isDangerousScope,
  isReservedAdminScope,
  parsePromptMode,
  type StepUpDecision,
  stepUpErrorForPromptNone,
  type StepUpInput,
} from './step-up';

describe('parsePromptMode', () => {
  it('accepts the known OIDC prompt values', () => {
    expect(parsePromptMode('login')).toBe('login');
    expect(parsePromptMode('consent')).toBe('consent');
    expect(parsePromptMode('none')).toBe('none');
  });

  it('returns null for absent / unknown values (fail-closed)', () => {
    expect(parsePromptMode(undefined)).toBeNull();
    expect(parsePromptMode('select_account')).toBeNull();
    expect(parsePromptMode('LOGIN')).toBeNull();
    expect(parsePromptMode('')).toBeNull();
  });
});

describe('isDangerousScope', () => {
  it('classifies write:* scopes as dangerous', () => {
    expect(isDangerousScope('write:files')).toBe(true);
    expect(isDangerousScope('write:anything')).toBe(true);
  });

  it('classifies the higher agent modes (admin/exec) as dangerous', () => {
    expect(isDangerousScope('agent:admin')).toBe(true);
    expect(isDangerousScope('agent:exec')).toBe(true);
  });

  it('does NOT classify read-only / readonly-mode scopes as dangerous', () => {
    expect(isDangerousScope('read:files')).toBe(false);
    expect(isDangerousScope('mcp:read')).toBe(false);
    expect(isDangerousScope('agent:readonly')).toBe(false);
    expect(isDangerousScope('openid')).toBe(false);
  });

  // The maintainer's decision on #959: every reserved admin scope is dangerous.
  it('classifies every reserved admin scope (qauth:admin:*) as dangerous (#959)', () => {
    expect(isDangerousScope('qauth:admin:read')).toBe(true);
    expect(isDangerousScope('qauth:admin:write')).toBe(true);
    expect(isDangerousScope('qauth:admin:security')).toBe(true);
    // One added later, and one that differs only in case, are classed with them.
    expect(isDangerousScope('qauth:admin:unknown')).toBe(true);
    expect(isDangerousScope('QAuth:Admin:Security')).toBe(true);
  });

  it("does NOT classify the account and developer APIs' scopes, or other servers' admin scopes", () => {
    expect(isDangerousScope('qauth:account:read')).toBe(false);
    expect(isDangerousScope('qauth:developer:read')).toBe(false);
    expect(isDangerousScope('admin:org')).toBe(false);
    expect(isDangerousScope('qauth:administrator')).toBe(false);
  });
});

describe('isReservedAdminScope', () => {
  it('holds for the qauth:admin: namespace only, in any case', () => {
    expect(isReservedAdminScope('qauth:admin:security')).toBe(true);
    expect(isReservedAdminScope('QAUTH:ADMIN:READ')).toBe(true);
    expect(isReservedAdminScope('qauth:admin')).toBe(false);
    expect(isReservedAdminScope('qauth:account:write')).toBe(false);
    expect(isReservedAdminScope('x-qauth:admin:read')).toBe(false);
  });
});

describe('elevatedScopes', () => {
  it('returns scopes not covered by prior consent, deduped + order-preserving', () => {
    expect(
      elevatedScopes(['mcp:read', 'mcp:write', 'mcp:write'], ['mcp:read'])
    ).toEqual(['mcp:write']);
  });

  it('returns empty when the request is fully within the prior grant', () => {
    expect(elevatedScopes(['mcp:read'], ['mcp:read', 'mcp:write'])).toEqual([]);
  });

  it('treats an empty prior consent as everything being elevated', () => {
    expect(elevatedScopes(['mcp:read', 'mcp:write'], [])).toEqual([
      'mcp:read',
      'mcp:write',
    ]);
  });
});

describe('evaluateStepUp', () => {
  const NOW = 1_000_000_000_000;
  const base: StepUpInput = {
    requestedScopes: [],
    priorConsentScopes: [],
    prompt: null,
    maxAgeSeconds: null,
    authTimeMs: NOW, // fresh by default
    nowMs: NOW,
    freshAuthWindowMs: 120_000,
  };

  it('no elevation, no prompt, no dangerous scope ⇒ no step-up', () => {
    const d = evaluateStepUp({
      ...base,
      requestedScopes: ['mcp:read'],
      priorConsentScopes: ['mcp:read'],
    });
    expect(d.requiresFreshLogin).toBe(false);
    expect(d.requiresConsent).toBe(false);
    expect(d.elevated).toEqual([]);
  });

  it('widening the scope set requires consent (incremental consent), not silent widening', () => {
    const d = evaluateStepUp({
      ...base,
      requestedScopes: ['mcp:read', 'mcp:write'],
      priorConsentScopes: ['mcp:read'],
    });
    expect(d.requiresConsent).toBe(true);
    expect(d.elevated).toEqual(['mcp:write']);
    // mcp:write is not dangerous → fresh login not forced by danger; session is
    // fresh anyway.
    expect(d.requiresFreshLogin).toBe(false);
  });

  it('a dangerous elevated scope forces a fresh login when the session is stale', () => {
    const d = evaluateStepUp({
      ...base,
      requestedScopes: ['agent:exec'],
      priorConsentScopes: [],
      authTimeMs: NOW - 10 * 60 * 1000, // 10 min old, outside the 2 min window
    });
    expect(d.dangerous).toEqual(['agent:exec']);
    expect(d.requiresFreshLogin).toBe(true);
    expect(d.requiresConsent).toBe(true);
  });

  it('a dangerous scope ALREADY covered by prior consent still forces fresh auth (no elevation needed)', () => {
    // Should-fix #2: dangerous gating spans all requested scopes, not just the
    // elevated subset, so a "remembered" dangerous grant cannot be replayed off
    // a stale session without a fresh authentication.
    const d = evaluateStepUp({
      ...base,
      requestedScopes: ['write:files'],
      priorConsentScopes: ['write:files'], // already remembered → NOT elevated
      authTimeMs: NOW - 10 * 60 * 1000, // stale
    });
    expect(d.elevated).toEqual([]); // nothing newly requested
    expect(d.dangerous).toEqual(['write:files']); // but still dangerous
    expect(d.requiresFreshLogin).toBe(true); // and still gated
    // No elevation → no forced consent on its own (the danger drives login).
    expect(d.requiresConsent).toBe(false);
  });

  it('a dangerous elevated scope is satisfied by a recent (in-window) authentication', () => {
    const d = evaluateStepUp({
      ...base,
      requestedScopes: ['write:files'],
      priorConsentScopes: [],
      authTimeMs: NOW - 30 * 1000, // 30s old, inside the 2 min window
    });
    expect(d.dangerous).toEqual(['write:files']);
    // Re-auth just happened → not forced again (prevents the redirect loop).
    expect(d.requiresFreshLogin).toBe(false);
    // Still must be consented (it is an elevation).
    expect(d.requiresConsent).toBe(true);
  });

  it('prompt=login forces a fresh login only when auth is outside the window', () => {
    const stale = evaluateStepUp({
      ...base,
      prompt: 'login',
      authTimeMs: NOW - 10 * 60 * 1000,
    });
    expect(stale.requiresFreshLogin).toBe(true);

    const fresh = evaluateStepUp({
      ...base,
      prompt: 'login',
      authTimeMs: NOW - 1000,
    });
    expect(fresh.requiresFreshLogin).toBe(false);
  });

  it('prompt=consent forces consent even with no elevation', () => {
    const d = evaluateStepUp({
      ...base,
      prompt: 'consent',
      requestedScopes: ['mcp:read'],
      priorConsentScopes: ['mcp:read'],
    });
    expect(d.requiresConsent).toBe(true);
    expect(d.elevated).toEqual([]);
  });

  // OIDC `auth_time` is second-granular: a just-completed login (sub-second
  // age) MUST satisfy max_age=0 so the authorize→login→authorize round-trip
  // terminates. A millisecond-precision comparison here would loop forever
  // (the prior bug this test now guards against).
  it('max_age=0 is satisfied by a sub-second-old authentication (no infinite loop)', () => {
    const justLoggedIn = evaluateStepUp({
      ...base,
      maxAgeSeconds: 0,
      authTimeMs: NOW - 40, // 40ms old — floor(0.04s) = 0, so 0 > 0 is false
    });
    expect(justLoggedIn.requiresFreshLogin).toBe(false);

    // But an authentication a full second or more old DOES exceed max_age=0.
    const oneSecondOld = evaluateStepUp({
      ...base,
      maxAgeSeconds: 0,
      authTimeMs: NOW - 1500, // floor(1.5s) = 1 > 0
    });
    expect(oneSecondOld.requiresFreshLogin).toBe(true);
  });

  it('max_age is enforced exactly against its own value, not widened by the window', () => {
    // 60s max_age, session 90s old → exceeded, even though the freshness window
    // (120s) would have accepted it for prompt=login purposes.
    const exceeded = evaluateStepUp({
      ...base,
      maxAgeSeconds: 60,
      authTimeMs: NOW - 90 * 1000,
    });
    expect(exceeded.requiresFreshLogin).toBe(true);

    const within = evaluateStepUp({
      ...base,
      maxAgeSeconds: 60,
      authTimeMs: NOW - 30 * 1000,
    });
    expect(within.requiresFreshLogin).toBe(false);
  });

  // ADR-008 §5 (#197): `enforceDangerousStepUp` gates ONLY the automatic
  // dangerous-scope fresh-login. Explicit client requests (prompt/max_age) are
  // always honoured. Defaults to true (strict) when omitted.
  // #959: an admin scope steps up by the same rules as every other dangerous
  // scope.
  describe('a reserved admin scope (#959)', () => {
    const STALE = NOW - 10 * 60 * 1000; // outside the 2 min window

    it('forces a fresh login on a stale session, and asks for consent when it is new', () => {
      const d = evaluateStepUp({
        ...base,
        requestedScopes: ['openid', 'qauth:admin:security'],
        priorConsentScopes: ['openid'],
        authTimeMs: STALE,
      });
      expect(d.elevated).toEqual(['qauth:admin:security']);
      expect(d.dangerous).toEqual(['qauth:admin:security']);
      expect(d.requiresFreshLogin).toBe(true);
      expect(d.requiresConsent).toBe(true);
    });

    it('still forces a fresh login when a remembered consent already covers it', () => {
      const d = evaluateStepUp({
        ...base,
        requestedScopes: ['qauth:admin:read'],
        priorConsentScopes: ['qauth:admin:read'],
        authTimeMs: STALE,
      });
      expect(d.elevated).toEqual([]);
      expect(d.dangerous).toEqual(['qauth:admin:read']);
      expect(d.requiresFreshLogin).toBe(true);
    });

    it('is satisfied by a sign-in inside the window, so the return trip ends', () => {
      const d = evaluateStepUp({
        ...base,
        requestedScopes: ['qauth:admin:security'],
        priorConsentScopes: ['qauth:admin:security'],
        authTimeMs: NOW - 30 * 1000,
      });
      expect(d.requiresFreshLogin).toBe(false);
    });

    it('answers login_required under prompt=none on a stale session', () => {
      const d = evaluateStepUp({
        ...base,
        requestedScopes: ['qauth:admin:write'],
        priorConsentScopes: ['qauth:admin:write'],
        prompt: 'none',
        authTimeMs: STALE,
      });
      expect(stepUpErrorForPromptNone(d)).toBe('login_required');
    });

    it('follows the environment profile as every dangerous scope does', () => {
      const d = evaluateStepUp({
        ...base,
        requestedScopes: ['qauth:admin:security'],
        priorConsentScopes: ['qauth:admin:security'],
        authTimeMs: STALE,
        enforceDangerousStepUp: false,
      });
      expect(d.dangerous).toEqual(['qauth:admin:security']);
      expect(d.requiresFreshLogin).toBe(false);
    });
  });

  describe('enforceDangerousStepUp (environment-gated automatic step-up)', () => {
    const staleDangerous: StepUpInput = {
      ...base,
      requestedScopes: ['agent:exec'],
      priorConsentScopes: [],
      authTimeMs: NOW - 10 * 60 * 1000, // stale, outside the freshness window
    };

    it('defaults to enforced (omitted ⇒ dangerous scope forces fresh login)', () => {
      const d = evaluateStepUp(staleDangerous);
      expect(d.dangerous).toEqual(['agent:exec']);
      expect(d.requiresFreshLogin).toBe(true);
    });

    it('enforced (staging/production): dangerous scope forces fresh login', () => {
      const d = evaluateStepUp({
        ...staleDangerous,
        enforceDangerousStepUp: true,
      });
      expect(d.requiresFreshLogin).toBe(true);
    });

    it('relaxed (development): the AUTOMATIC dangerous-scope step-up is not forced', () => {
      const d = evaluateStepUp({
        ...staleDangerous,
        enforceDangerousStepUp: false,
      });
      // The scope is still classified dangerous (for audit), but the server no
      // longer forces a fresh login off that classification in development.
      expect(d.dangerous).toEqual(['agent:exec']);
      expect(d.requiresFreshLogin).toBe(false);
    });

    it('relaxed development STILL honours an explicit prompt=login (client opt-in always wins)', () => {
      const d = evaluateStepUp({
        ...staleDangerous,
        enforceDangerousStepUp: false,
        prompt: 'login',
      });
      expect(d.requiresFreshLogin).toBe(true);
    });

    it('relaxed development STILL honours an explicit max_age (client opt-in always wins)', () => {
      const d = evaluateStepUp({
        ...staleDangerous,
        enforceDangerousStepUp: false,
        maxAgeSeconds: 0, // demand a brand-new authentication
      });
      expect(d.requiresFreshLogin).toBe(true);
    });
  });

  // ADR-017 Decision 9 (#633): a native_backend client's request asks for a
  // fresh login whatever its own prompt says, and keeps that prompt.
  describe('forceFreshLogin', () => {
    const stale = { ...base, authTimeMs: NOW - 10 * 60_000 };

    it('asks for a fresh login on a sign-in older than the window, as prompt=login does', () => {
      expect(
        evaluateStepUp({ ...stale, forceFreshLogin: true }).requiresFreshLogin
      ).toBe(true);
      expect(
        evaluateStepUp({ ...stale, forceFreshLogin: false }).requiresFreshLogin
      ).toBe(false);
      expect(evaluateStepUp(stale).requiresFreshLogin).toBe(false);
    });

    it('accepts a sign-in within the window, so the return trip ends', () => {
      const d = evaluateStepUp({
        ...base,
        authTimeMs: NOW - 60_000,
        forceFreshLogin: true,
      });
      expect(d.requiresFreshLogin).toBe(false);
    });

    it("keeps the request's prompt=consent: the consent screen is still asked for", () => {
      const d = evaluateStepUp({
        ...base,
        requestedScopes: ['email'],
        priorConsentScopes: ['email'],
        prompt: 'consent',
        forceFreshLogin: true,
      });
      expect(d.requiresConsent).toBe(true);
      expect(d.requiresFreshLogin).toBe(false);
    });

    it('holds for a development client too, unlike the dangerous-scope rule', () => {
      const d = evaluateStepUp({
        ...stale,
        enforceDangerousStepUp: false,
        forceFreshLogin: true,
      });
      expect(d.requiresFreshLogin).toBe(true);
    });
  });
});

describe('stepUpErrorForPromptNone', () => {
  function decision(over: Partial<StepUpDecision>): StepUpDecision {
    return {
      elevated: [],
      dangerous: [],
      requiresFreshLogin: false,
      requiresConsent: false,
      ...over,
    };
  }

  it('returns login_required when a fresh login is needed (takes precedence)', () => {
    expect(
      stepUpErrorForPromptNone(
        decision({ requiresFreshLogin: true, requiresConsent: true })
      )
    ).toBe('login_required');
  });

  it('returns consent_required when only consent is needed', () => {
    expect(stepUpErrorForPromptNone(decision({ requiresConsent: true }))).toBe(
      'consent_required'
    );
  });

  it('returns null when no interaction is required (request may proceed)', () => {
    expect(stepUpErrorForPromptNone(decision({}))).toBeNull();
  });
});
