/**
 * TEST SUPPORT — a registration whose attestation statement carries a
 * certificate chain, in the `android-key` and `android-safetynet` formats.
 *
 * Everything is made here: a root the test configures as trusted, an issuing
 * CA, an end-entity certificate and a leaf below it. No real authenticator or
 * certificate authority is involved.
 *
 * Lives in `testing/`, outside `src/`, under the rule in
 * `src/test-support-boundary.test.ts`.
 */
import crypto from 'node:crypto';

import type { RegistrationCheck } from '../src/webauthn/webauthn-verifier';

const RP_ID = 'auth.example.test';
const ORIGIN = `https://${RP_ID}`;
const CRL_URL = 'https://crl.example.test/list';

const derLen = (n: number): Buffer => {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let v = n; v > 0; v = Math.floor(v / 256)) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
};
const tlv = (tag: number, ...parts: Buffer[]): Buffer => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), derLen(body.length), body]);
};
const seq = (...p: Buffer[]) => tlv(0x30, ...p);
const octet = (b: Buffer) => tlv(0x04, b);
const bits = (b: Buffer, unused = 0) => tlv(0x03, Buffer.from([unused]), b);
const int = (n: number) => tlv(0x02, Buffer.from([n]));
const enumerated = (n: number) => tlv(0x0a, Buffer.from([n]));
const TRUE = tlv(0x01, Buffer.from([0xff]));
const oid = (dotted: string) => {
  const [first = 0, second = 0, ...rest] = dotted.split('.').map(Number);
  const out = [first * 40 + second];
  for (const arc of rest) {
    const chunk = [arc & 0x7f];
    for (let v = Math.floor(arc / 128); v > 0; v = Math.floor(v / 128))
      chunk.unshift((v & 0x7f) | 0x80);
    out.push(...chunk);
  }
  return tlv(0x06, Buffer.from(out));
};
const time = (d: Date) =>
  tlv(
    0x17,
    Buffer.from(
      `${d.toISOString().replace(/[-:T]/g, '').slice(2, 14)}Z`,
      'ascii'
    )
  );
const name = (cn: string) =>
  seq(tlv(0x31, seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(cn)))));
const ext = (o: string, value: Buffer, critical = false) =>
  seq(oid(o), ...(critical ? [TRUE] : []), octet(value));
const ES256 = seq(oid('1.2.840.10045.4.3.2'));
const sha256 = (b: Buffer) => crypto.createHash('sha256').update(b).digest();
const newKey = () => crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });

const CA = ext('2.5.29.19', seq(TRUE), true);
const NOT_CA = ext('2.5.29.19', seq(), true);
const KU_CERT_SIGN = ext('2.5.29.15', bits(Buffer.from([0x04]), 2), true);
const KU_DIGITAL_SIGNATURE = ext(
  '2.5.29.15',
  bits(Buffer.from([0x80]), 7),
  true
);
const EKU_SERVER_AUTH = ext('2.5.29.37', seq(oid('1.3.6.1.5.5.7.3.1')));
const crlPoint = (url: string) =>
  ext('2.5.29.31', seq(seq(tlv(0xa0, tlv(0xa0, tlv(0x86, Buffer.from(url)))))));
const keyDescription = (challenge: Buffer) =>
  ext(
    '1.3.6.1.4.1.11129.2.1.17',
    seq(
      int(3),
      enumerated(1),
      int(4),
      enumerated(1),
      octet(challenge),
      octet(Buffer.alloc(0)),
      seq(),
      seq()
    )
  );

function cert(
  subject: string,
  issuer: string,
  publicKey: crypto.KeyObject,
  signingKey: crypto.KeyObject,
  extensions: Buffer[]
): Buffer {
  const tbs = seq(
    tlv(0xa0, int(2)),
    tlv(0x02, Buffer.concat([Buffer.from([0x01]), crypto.randomBytes(8)])),
    ES256,
    name(issuer),
    seq(
      time(new Date(Date.now() - 86_400_000)),
      time(new Date(Date.now() + 30 * 86_400_000))
    ),
    name(subject),
    publicKey.export({ type: 'spki', format: 'der' }) as Buffer,
    tlv(0xa3, seq(...extensions))
  );
  return seq(tbs, ES256, bits(crypto.sign('sha256', tbs, signingKey)));
}

const head = (major: number, n: number): Buffer =>
  n < 24
    ? Buffer.from([(major << 5) | n])
    : n < 256
      ? Buffer.from([(major << 5) | 24, n])
      : Buffer.from([(major << 5) | 25, n >> 8, n & 0xff]);
const cInt = (n: number) => (n >= 0 ? head(0, n) : head(1, -1 - n));
const cBytes = (b: Buffer) => Buffer.concat([head(2, b.length), b]);
const cText = (t: string) =>
  Buffer.concat([head(3, Buffer.byteLength(t)), Buffer.from(t)]);
const cArray = (i: Buffer[]) => Buffer.concat([head(4, i.length), ...i]);
const cMap = (p: Buffer[][]) => Buffer.concat([head(5, p.length), ...p.flat()]);

/** A ceremony: client data, authenticator data and the credential's key. */
function ceremony() {
  const credential = newKey();
  const challenge = crypto.randomBytes(32).toString('base64url');
  const clientDataJSON = Buffer.from(
    JSON.stringify({
      type: 'webauthn.create',
      challenge,
      origin: ORIGIN,
      crossOrigin: false,
    })
  );
  const jwk = credential.publicKey.export({ format: 'jwk' });
  const credentialId = crypto.randomBytes(32);
  const authData = Buffer.concat([
    sha256(Buffer.from(RP_ID)),
    Buffer.from([0x45]),
    Buffer.alloc(20),
    Buffer.from([0, 32]),
    credentialId,
    cMap([
      [cInt(1), cInt(2)],
      [cInt(3), cInt(-7)],
      [cInt(-1), cInt(1)],
      [cInt(-2), cBytes(Buffer.from(jwk.x as string, 'base64url'))],
      [cInt(-3), cBytes(Buffer.from(jwk.y as string, 'base64url'))],
    ]),
  ]);
  const check = (fmt: string, attStmt: Buffer): RegistrationCheck => {
    const attestationObject = cMap([
      [cText('fmt'), cText(fmt)],
      [cText('attStmt'), attStmt],
      [cText('authData'), cBytes(authData)],
    ]);
    const id = credentialId.toString('base64url');
    return {
      response: {
        id,
        rawId: id,
        type: 'public-key',
        response: {
          clientDataJSON: clientDataJSON.toString('base64url'),
          attestationObject: attestationObject.toString('base64url'),
        },
        clientExtensionResults: {},
      } as RegistrationCheck['response'],
      expectedChallenge: challenge,
      expectedOrigins: [ORIGIN],
      expectedRpId: RP_ID,
      requireUserVerification: true,
    };
  };
  return {
    credential,
    clientDataHash: sha256(clientDataJSON),
    authData,
    check,
  };
}

/** An `android-key` registration: a leaf for the credential's key under `issuerKey`. */
function androidKeyRegistration(
  issuer: string,
  issuerKey: crypto.KeyObject,
  above: Buffer[]
) {
  const c = ceremony();
  const leaf = cert('leaf', issuer, c.credential.publicKey, issuerKey, [
    keyDescription(c.clientDataHash),
    crlPoint(CRL_URL),
  ]);
  const sig = crypto.sign(
    'sha256',
    Buffer.concat([c.authData, c.clientDataHash]),
    c.credential.privateKey
  );
  return c.check(
    'android-key',
    cMap([
      [cText('alg'), cInt(-7)],
      [cText('sig'), cBytes(sig)],
      [cText('x5c'), cArray([leaf, ...above].map(cBytes))],
    ])
  );
}

/** An `android-safetynet` registration: an `attest.android.com` leaf under `issuerKey`. */
function safetyNetRegistration(
  issuer: string,
  issuerKey: crypto.KeyObject,
  above: Buffer[]
) {
  const c = ceremony();
  const leafKey = newKey();
  const leaf = cert(
    'attest.android.com',
    issuer,
    leafKey.publicKey,
    issuerKey,
    [crlPoint(CRL_URL)]
  );
  const part = (v: unknown) =>
    Buffer.from(JSON.stringify(v)).toString('base64url');
  const signed = `${part({ alg: 'ES256', x5c: [leaf, ...above].map((d) => d.toString('base64')) })}.${part(
    {
      nonce: sha256(Buffer.concat([c.authData, c.clientDataHash])).toString(
        'base64'
      ),
      ctsProfileMatch: true,
      timestampMs: Date.now() - 1000,
    }
  )}`;
  const sig = crypto.sign('sha256', Buffer.from(signed), leafKey.privateKey);
  return c.check(
    'android-safetynet',
    cMap([
      [cText('alg'), cInt(-7)],
      [cText('ver'), cText('1')],
      [
        cText('response'),
        cBytes(Buffer.from(`${signed}.${sig.toString('base64url')}`)),
      ],
    ])
  );
}

/** A registration of `format` and the root its chain ends in. */
export function certifiedRegistration(
  format: 'android-key' | 'android-safetynet'
): {
  readonly check: RegistrationCheck;
  readonly root: Uint8Array<ArrayBuffer>;
} {
  const root = newKey();
  const rootDer = cert(
    'test root',
    'test root',
    root.publicKey,
    root.privateKey,
    [CA, KU_CERT_SIGN]
  );
  const ca = newKey();
  const caDer = cert('issuing CA', 'test root', ca.publicKey, root.privateKey, [
    CA,
    KU_CERT_SIGN,
  ]);
  const held = newKey();
  if (format === 'android-key') {
    const keyMintDer = cert(
      'Android Keystore Key',
      'issuing CA',
      held.publicKey,
      ca.privateKey,
      [KU_DIGITAL_SIGNATURE, keyDescription(crypto.randomBytes(16))]
    );
    return {
      check: androidKeyRegistration('Android Keystore Key', held.privateKey, [
        keyMintDer,
        caDer,
        rootDer,
      ]),
      root: new Uint8Array(rootDer),
    };
  }
  const tlsDer = cert(
    'service.example.test',
    'issuing CA',
    held.publicKey,
    ca.privateKey,
    [NOT_CA, KU_DIGITAL_SIGNATURE, EKU_SERVER_AUTH]
  );
  return {
    check: safetyNetRegistration('service.example.test', held.privateKey, [
      tlsDer,
      caDer,
    ]),
    root: new Uint8Array(rootDer),
  };
}
