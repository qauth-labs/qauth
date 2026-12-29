#!/usr/bin/env node
/**
 * How a client of a replay authenticates, for the bindings under graphs/ (#565): a binding runs it
 * in a scenario's setup and keeps what it prints.
 *
 *   client-authentication.mjs basic <client_id> <variable>
 *     an `Authorization: Basic` value (RFC 6749 §2.3.1). The secret is read from the environment
 *     variable named, so it is on no command line.
 *   client-authentication.mjs assertion <client_id> <issuer>
 *     a private_key_jwt assertion (RFC 7523 §3), good for a minute, signed with the example key of
 *     RFC 8037, whose private half is published: the key of graphs/fixtures/seed-manifest.json.
 */
import { createPrivateKey, randomUUID, sign } from 'node:crypto';

/** RFC 8037 Appendix A.1. Everybody has it: a client that lists it is a fixture and nothing else. */
const EXAMPLE_KEY = {
  kty: 'OKP',
  crv: 'Ed25519',
  x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
  d: 'nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A',
};

const [kind, client, of] = process.argv.slice(2);

/** RFC 6749 §2.3.1: the id and the secret are form-encoded before they are joined. */
const formEncoded = (text) =>
  new URLSearchParams([['', text]]).toString().slice(1);

function basic() {
  const secret = process.env[of];
  if (!secret) throw new Error(`${of} is not set in the environment`);
  const pair = `${formEncoded(client)}:${formEncoded(secret)}`;
  return `Basic ${Buffer.from(pair).toString('base64')}`;
}

function assertion() {
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    iss: client,
    sub: client,
    aud: of,
    iat: now,
    exp: now + 60,
    jti: randomUUID(),
  };
  const signed = [{ alg: 'EdDSA', typ: 'JWT' }, claims]
    .map((part) => Buffer.from(JSON.stringify(part)).toString('base64url'))
    .join('.');
  const key = createPrivateKey({ key: EXAMPLE_KEY, format: 'jwk' });
  return `${signed}.${sign(null, Buffer.from(signed), key).toString('base64url')}`;
}

const kinds = { basic, assertion };
try {
  if (!Object.hasOwn(kinds, kind ?? '') || !client || !of) {
    throw new Error(
      'basic <client_id> <variable>, or assertion <client_id> <issuer>'
    );
  }
  process.stdout.write(kinds[kind]());
} catch (error) {
  console.error(`client-authentication: ${error.message}`);
  process.exitCode = 1;
}
