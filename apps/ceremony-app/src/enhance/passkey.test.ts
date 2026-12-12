// @vitest-environment jsdom
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';

/**
 * The passkey screens' script (`passkey.js`), run on a page shaped as the
 * passkey controls render it, with `navigator.credentials` and
 * `PublicKeyCredential` stubbed: no browser here has an authenticator.
 */

const SOURCE = readFileSync(join(import.meta.dirname, 'passkey.js'), 'utf8');
const ANSWER = '/interaction/v1-rc.0/aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU/answer';

/** base64url of `text`, as the engine sends a challenge. */
const b64 = (text: string) => Buffer.from(text).toString('base64url');
const CHALLENGE = b64('challenge-of-32-random-bytes-----');
const GET_OPTIONS = {
  challenge: CHALLENGE,
  rpId: 'localhost',
  timeout: 60000,
  userVerification: 'required',
};
const CREATE_OPTIONS = {
  challenge: CHALLENGE,
  rp: { id: 'localhost', name: 'Example' },
  pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
  timeout: 60000,
  authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
  attestation: 'none',
};

const STATES = ['waiting', 'cancelled', 'timeout', 'failed']
  .map((state) => `<div data-passkey-state="${state}" hidden>${state}</div>`)
  .join('');

function control(kind: 'get' | 'create', options: unknown, extra = ''): string {
  const attribute = JSON.stringify(options).replaceAll('"', '&quot;');
  return `
    <div data-passkey-control hidden>
      <form method="post" action="${ANSWER}" data-answer data-passkey="${kind}" data-options="${attribute}">
        <input type="hidden" name="type" value="urn:qauth:ia:webauthn_${kind}:v1-rc.0">
        <input type="hidden" name="csrf" value="csrf-1">
        <input type="hidden" name="webauthn_response" value="">
        ${extra}
        <button type="button" data-passkey-start>Go</button>
        ${STATES}
      </form>
    </div>
    <div data-passkey-unsupported>Passkeys are not available here</div>`;
}

const NICKNAME = '<input name="nickname" id="passkey-nickname">';

/** Bytes as an ArrayBuffer. */
const buffer = (text: string) => new TextEncoder().encode(text).buffer;

/** A credential as a browser returns one from `get()`. */
const assertion = {
  id: b64('credential-1'),
  rawId: buffer('credential-1'),
  type: 'public-key',
  authenticatorAttachment: 'platform',
  getClientExtensionResults: () => ({}),
  response: {
    clientDataJSON: buffer('{"type":"webauthn.get"}'),
    authenticatorData: buffer('authenticator-data'),
    signature: buffer('signature'),
    userHandle: buffer('user-handle'),
  },
};

/** A credential as a browser returns one from `create()`. */
const registration = {
  id: b64('credential-2'),
  rawId: buffer('credential-2'),
  type: 'public-key',
  authenticatorAttachment: null,
  getClientExtensionResults: () => ({ credProps: { rk: true } }),
  response: {
    clientDataJSON: buffer('{"type":"webauthn.create"}'),
    attestationObject: buffer('attestation-object'),
    getTransports: () => ['internal', 'hybrid'],
  },
};

let posted: Record<string, FormDataEntryValue>[];
let credentials: { get: ReturnType<typeof vi.fn>; create: ReturnType<typeof vi.fn> };

/** The user entity and the passkeys to exclude, as the personal read holds them. */
const PERSONAL = {
  user: { id: b64('user-handle'), name: 'alice@example.com', displayName: 'alice@example.com' },
  excludeCredentials: [{ type: 'public-key', id: b64('old-passkey'), transports: ['usb'] }],
};

/**
 * Draw `html` and run the script, with WebAuthn when `webauthn`, conditional mediation when
 * `conditional`, and `personal` as the personal read the sign-in script keeps.
 */
function run(
  html: string,
  {
    webauthn = true,
    conditional = false,
    personal = Promise.resolve<unknown>(PERSONAL),
  }: { webauthn?: boolean; conditional?: boolean; personal?: Promise<unknown> } = {}
) {
  document.body.innerHTML = html;
  vi.stubGlobal('qauthPersonal', personal);
  posted = [];
  for (const form of document.querySelectorAll('form')) {
    form.addEventListener('submit', (event) => {
      event.preventDefault();
      posted.push(Object.fromEntries(new FormData(form)));
    });
  }
  credentials = { get: vi.fn(), create: vi.fn() };
  vi.stubGlobal('navigator', { ...navigator, credentials: webauthn ? credentials : undefined });
  vi.stubGlobal(
    'PublicKeyCredential',
    webauthn ? { isConditionalMediationAvailable: async () => conditional } : undefined
  );
  new Function(SOURCE)();
}

const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
const press = () => (document.querySelector('[data-passkey-start]') as HTMLButtonElement).click();
const shown = () =>
  [...document.querySelectorAll<HTMLElement>('[data-passkey-state]')]
    .filter((el) => !el.hidden)
    .map((el) => el.dataset['passkeyState']);
const decoded = (value: unknown) => new TextDecoder().decode(value as Uint8Array);

afterEach(() => {
  vi.unstubAllGlobals();
  document.body.innerHTML = '';
});

describe('the passkey script', () => {
  it('leaves the controls hidden and the note shown without WebAuthn', () => {
    run(control('get', GET_OPTIONS), { webauthn: false });
    expect((document.querySelector('[data-passkey-control]') as HTMLElement).hidden).toBe(true);
    expect((document.querySelector('[data-passkey-unsupported]') as HTMLElement).hidden).toBe(
      false
    );
  });

  it('shows the controls and hides the note where WebAuthn is', () => {
    run(control('get', GET_OPTIONS));
    expect((document.querySelector('[data-passkey-control]') as HTMLElement).hidden).toBe(false);
    expect((document.querySelector('[data-passkey-unsupported]') as HTMLElement).hidden).toBe(true);
  });

  it("signs in with the engine's options and posts the assertion as toJSON() would", async () => {
    run(control('get', GET_OPTIONS));
    let resolve: (value: unknown) => void = () => undefined;
    credentials.get.mockReturnValue(new Promise((done) => (resolve = done)));
    press();
    expect(shown()).toEqual(['waiting']);
    const [{ publicKey, signal }] = credentials.get.mock.calls[0] as [
      { publicKey: Record<string, unknown>; signal: AbortSignal },
    ];
    expect(decoded(publicKey['challenge'])).toBe('challenge-of-32-random-bytes-----');
    expect(publicKey).toMatchObject({
      rpId: 'localhost',
      timeout: 60000,
      userVerification: 'required',
    });
    expect(signal).toBeInstanceOf(AbortSignal);
    resolve(assertion);
    await settle();
    expect(shown()).toEqual([]);
    expect(posted).toHaveLength(1);
    expect(JSON.parse(posted[0]?.['webauthn_response'] as string)).toEqual({
      id: b64('credential-1'),
      rawId: b64('credential-1'),
      type: 'public-key',
      authenticatorAttachment: 'platform',
      clientExtensionResults: {},
      response: {
        clientDataJSON: b64('{"type":"webauthn.get"}'),
        authenticatorData: b64('authenticator-data'),
        signature: b64('signature'),
        userHandle: b64('user-handle'),
      },
    });
  });

  it('says a closed prompt was cancelled, a late one timed out, and anything else failed', async () => {
    for (const [error, state] of [
      [new DOMException('closed', 'NotAllowedError'), 'cancelled'],
      [new DOMException('slow', 'TimeoutError'), 'timeout'],
      [new DOMException('held', 'InvalidStateError'), 'failed'],
      [new Error('broken'), 'failed'],
    ] as const) {
      run(control('get', GET_OPTIONS));
      credentials.get.mockRejectedValue(error);
      press();
      await settle();
      expect(shown()).toEqual([state]);
      expect(posted).toEqual([]);
    }
  });

  it('counts a refusal at the end of the timeout as timed out', async () => {
    run(control('get', { ...GET_OPTIONS, timeout: 1000 }));
    credentials.get.mockRejectedValue(new DOMException('gone', 'NotAllowedError'));
    press();
    await settle();
    expect(shown()).toEqual(['timeout']);
  });

  it('creates a passkey only once the personal data is in, for its user and without its passkeys', async () => {
    let give: (personal: unknown) => void = () => undefined;
    run(control('create', CREATE_OPTIONS, NICKNAME), {
      personal: new Promise((resolve) => (give = resolve)),
    });
    const button = document.querySelector('[data-passkey-start]') as HTMLButtonElement;
    await settle();
    expect(button.disabled).toBe(true);
    expect(shown()).toEqual([]);
    give(PERSONAL);
    await settle();
    expect(button.disabled).toBe(false);
    expect(shown()).toEqual([]);
    credentials.create.mockResolvedValue(registration);
    (document.querySelector('[name=nickname]') as HTMLInputElement).value =
      '  Work <b>laptop</b>\u0007 ';
    press();
    await settle();
    const [{ publicKey }] = credentials.create.mock.calls[0] as [
      {
        publicKey: {
          user: { id: Uint8Array; name: string };
          excludeCredentials: { id: Uint8Array }[];
          rp: unknown;
        };
      },
    ];
    expect(decoded(publicKey.user.id)).toBe('user-handle');
    expect(publicKey.user.name).toBe('alice@example.com');
    expect(decoded(publicKey.excludeCredentials[0]?.id)).toBe('old-passkey');
    expect(publicKey.rp).toEqual({ id: 'localhost', name: 'Example' });
    expect(posted).toHaveLength(1);
    expect(posted[0]?.['nickname']).toBe('Work blaptop/b');
    expect(JSON.parse(posted[0]?.['webauthn_response'] as string)).toEqual({
      id: b64('credential-2'),
      rawId: b64('credential-2'),
      type: 'public-key',
      clientExtensionResults: { credProps: { rk: true } },
      response: {
        clientDataJSON: b64('{"type":"webauthn.create"}'),
        attestationObject: b64('attestation-object'),
        transports: ['internal', 'hybrid'],
      },
    });
  });

  it('reads personal data that came before the script ran', async () => {
    run(control('create', CREATE_OPTIONS), { personal: Promise.resolve(PERSONAL) });
    await settle();
    expect((document.querySelector('[data-passkey-start]') as HTMLButtonElement).disabled).toBe(
      false
    );
  });

  it('sends no name when none is given, and keeps a long one to 64 units', async () => {
    for (const [typed, sent] of [
      ['   ', undefined],
      ['😀'.repeat(40), '😀'.repeat(32)],
    ] as const) {
      run(control('create', CREATE_OPTIONS, NICKNAME));
      await settle();
      credentials.create.mockResolvedValue(registration);
      (document.querySelector('[name=nickname]') as HTMLInputElement).value = typed;
      press();
      await settle();
      expect(posted[0]?.['nickname']).toBe(sent);
    }
  });

  it('keeps the create button disabled, and says it failed, when the personal data could not be read', async () => {
    for (const personal of [Promise.resolve(undefined), Promise.resolve({})]) {
      run(control('create', CREATE_OPTIONS), { personal });
      await settle();
      expect((document.querySelector('[data-passkey-start]') as HTMLButtonElement).disabled).toBe(
        true
      );
      expect(shown()).toEqual(['failed']);
    }
  });

  it('turns Enter in the name field into a press, never a post without a response', async () => {
    run(control('create', CREATE_OPTIONS, NICKNAME));
    await settle();
    credentials.create.mockReturnValue(new Promise(() => undefined));
    (document.querySelector('form') as HTMLFormElement).requestSubmit();
    expect(posted).toEqual([]);
    expect(credentials.create).toHaveBeenCalledTimes(1);
  });

  it("offers the realm's passkeys in the address field's autofill, and stops for the button", async () => {
    run(
      `${control('get', GET_OPTIONS)}<input autocomplete="username webauthn" name="login_hint">`,
      { conditional: true }
    );
    credentials.get.mockReturnValue(new Promise(() => undefined));
    await settle();
    const [{ mediation, signal }] = credentials.get.mock.calls[0] as [
      { mediation: string; signal: AbortSignal },
    ];
    expect(mediation).toBe('conditional');
    expect(signal.aborted).toBe(false);
    press();
    expect(signal.aborted).toBe(true);
    expect(credentials.get).toHaveBeenCalledTimes(2);
    expect(credentials.get.mock.calls[1]?.[0]).not.toHaveProperty('mediation');
  });

  it('answers the step with a passkey chosen from the autofill', async () => {
    run(
      `${control('get', GET_OPTIONS)}<input autocomplete="username webauthn" name="login_hint">`,
      { conditional: true }
    );
    credentials.get.mockResolvedValue(assertion);
    await settle();
    await settle();
    expect(posted).toHaveLength(1);
  });

  it('starts no autofill request where the page has no webauthn field', async () => {
    run(control('get', GET_OPTIONS), { conditional: true });
    await settle();
    expect(credentials.get).not.toHaveBeenCalled();
  });
});
