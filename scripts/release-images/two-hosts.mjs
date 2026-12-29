#!/usr/bin/env node
/**
 * One image of a browser app serves two realm hosts by configuration alone
 * (#1513).
 *
 * Starts the same build of the app twice at the same time, each copy given a
 * stub realm of its own, on a host of its own: `http://localhost:<port>` and
 * `http://127.0.0.1:<port>`, the two names plain http is allowed on. Then it
 * asks each copy what a browser asks, and fails unless the answers name that
 * copy's realm and nothing of the other's:
 *
 * - the consoles and the developer portal: `GET /auth/login` redirects to
 *   their own realm's authorization endpoint, as their own client, back to
 *   their own URL. The endpoint comes from the realm's discovery document,
 *   which the app read from its own issuer.
 * - the ceremony app: the sign-in page shows its own realm's name, which the
 *   app read from its own Interaction API.
 *
 * Where one of those values was baked in at build time, both copies give the
 * same one, and one of them fails. What a page's script holds is not read here:
 * each app that hydrates refuses a build-time variable in its own
 * `src/environment.test.ts`.
 *
 *   node scripts/release-images/two-hosts.mjs <app> --image <reference>
 *   node scripts/release-images/two-hosts.mjs <app> --server <index.mjs>
 *
 * `--image` runs containers on the host's network, so it needs Docker on
 * Linux: CI's smoke jobs give it the image they built, and release-images.yml
 * the digest it published. `--server` runs a local build
 * (`dist/apps/<app>/server/index.mjs`) with this Node, and needs no Docker.
 *
 * Node built-ins alone, and the ceremony app's stub Interaction API, which
 * imports nothing else either: the smoke jobs install no workspace.
 */
import { spawn } from 'node:child_process';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { parseArgs } from 'node:util';

import {
  createInteractionStub,
  INTERACTION_ID,
} from '../../apps/ceremony-app/checks/interaction-stub.mts';
import { APPS, ceremonyProblems, signInProblems } from './two-hosts-lib.mjs';

/** The two loopback names every app allows plain http on: two hosts, one machine. */
const HOSTS = ['localhost', '127.0.0.1'];
const LISTEN = '127.0.0.1';
/** The name the ceremony app's stub gives its realm, in the page and in its footer. */
const STUB_REALM = 'Example realm';
const START_TIMEOUT_MS = 60_000;

/** @param {string} message @returns {never} */
function usage(message) {
  console.error(message);
  console.error(
    `Usage: two-hosts.mjs <${Object.keys(APPS).join('|')}> (--image <reference> | --server <index.mjs>)`
  );
  process.exit(2);
}

function readArguments() {
  try {
    return parseArgs({
      allowPositionals: true,
      options: { image: { type: 'string' }, server: { type: 'string' } },
    });
  } catch (error) {
    return usage(error instanceof Error ? error.message : String(error));
  }
}

const { positionals, values } = readArguments();
const [app = '', ...extra] = positionals;
const kind = Object.hasOwn(APPS, app) ? APPS[app] : undefined;
if (kind === undefined || extra.length > 0)
  usage(`Unknown app: ${positionals.join(' ') || '(none)'}`);
if ((values.image === undefined) === (values.server === undefined)) {
  usage('Give the app’s image or its built server, one of the two.');
}

/** What to undo at the end, last first. @type {(() => void | Promise<void>)[]} */
const cleanups = [];

/** `server` listening on a free port of {@link LISTEN}, closed at the end. */
async function listen(server) {
  await new Promise((done, failed) => {
    server.once('error', failed);
    server.listen(0, LISTEN, done);
  });
  cleanups.push(() => {
    server.close();
    server.closeAllConnections();
  });
  return server.address().port;
}

/** A port nothing listens on now, for the app: it takes its port as a setting. */
async function freePort() {
  const server = createServer();
  await new Promise((done) => server.listen(0, LISTEN, done));
  const { port } = server.address();
  await new Promise((done) => server.close(done));
  return port;
}

/**
 * A realm as an app signs in to it: its discovery document, and what the
 * developer portal asks before it listens, a revocation and a sign-in with
 * `prompt=none`, which it answers for `clientId` alone.
 */
async function signInRealm(host, clientId) {
  let origin = '';
  const port = await listen(
    createServer((request, response) => {
      const { pathname, searchParams } = new URL(
        request.url ?? '/',
        `http://${host}`
      );
      request.resume();
      if (
        pathname === '/oauth/authorize' &&
        searchParams.get('client_id') === clientId
      ) {
        const back = new URL(searchParams.get('redirect_uri') ?? '');
        back.searchParams.set('state', searchParams.get('state') ?? '');
        back.searchParams.set('error', 'login_required');
        response.writeHead(303, { location: back.href });
        response.end();
        return;
      }
      if (pathname === '/.well-known/openid-configuration') {
        response.writeHead(200, { 'content-type': 'application/json' });
        response.end(
          JSON.stringify({
            issuer: origin,
            authorization_endpoint: `${origin}/oauth/authorize`,
            token_endpoint: `${origin}/oauth/token`,
            jwks_uri: `${origin}/.well-known/jwks.json`,
            revocation_endpoint: `${origin}/oauth/revoke`,
            end_session_endpoint: `${origin}/oauth/logout`,
            code_challenge_methods_supported: ['S256'],
            token_endpoint_auth_methods_supported: ['private_key_jwt'],
          })
        );
        return;
      }
      response.writeHead(pathname === '/oauth/revoke' ? 200 : 404);
      response.end();
    })
  );
  origin = `http://${host}:${port}`;
  return origin;
}

/** A realm as the ceremony app reads it: the stub Interaction API, under a name of its own. */
async function ceremonyRealm(host, name) {
  const stubPort = await listen(createInteractionStub());
  const port = await listen(
    createServer((request, response) => {
      fetch(`http://${LISTEN}:${stubPort}${request.url}`)
        .then(async (answer) => {
          const body = (await answer.text()).replaceAll(STUB_REALM, name);
          response.writeHead(answer.status, {
            'content-type': answer.headers.get('content-type') ?? 'text/plain',
          });
          response.end(body);
        })
        .catch(() => response.destroy());
    })
  );
  return `http://${host}:${port}`;
}

/**
 * One copy of the app, started with `environment` and, when it needs one, the
 * directory its key is in. Its output is kept for a failure.
 */
function start(index, port, environment, keyDirectory) {
  const env = {
    ...environment,
    NODE_ENV: 'production',
    HOST: LISTEN,
    PORT: String(port),
  };
  const name = `qauth-two-hosts-${app}-${process.pid}-${index}`;
  let child;
  if (values.image !== undefined) {
    child = spawn('docker', [
      ...['run', '--rm', '--name', name, '--network', 'host'],
      ...(keyDirectory === undefined
        ? []
        : ['--volume', `${keyDirectory}:${keyDirectory}:ro`]),
      ...Object.entries(env).flatMap(([variable, value]) => [
        '--env',
        `${variable}=${value}`,
      ]),
      values.image,
    ]);
    cleanups.push(
      () =>
        new Promise((done) => {
          const remove = spawn('docker', ['rm', '--force', name], {
            stdio: 'ignore',
          });
          remove.once('error', () => done());
          remove.once('exit', () => done());
        })
    );
  } else {
    // Nothing of this process's own environment: the copy has what is given here alone.
    child = spawn(process.execPath, [resolve(values.server)], {
      env: { ...env, PATH: process.env.PATH ?? '' },
    });
    cleanups.push(() => {
      child.kill('SIGKILL');
    });
  }
  const copy = { output: '', exited: undefined };
  child.stdout.on('data', (chunk) => (copy.output += chunk));
  child.stderr.on('data', (chunk) => (copy.output += chunk));
  child.once('error', (error) => (copy.exited = error.message));
  child.once(
    'exit',
    (code, signal) => (copy.exited ??= `exit ${code ?? signal}`)
  );
  return copy;
}

/** The answer to `GET url` once the copy listens. */
async function answerOf(url, copy) {
  const deadline = Date.now() + START_TIMEOUT_MS;
  for (;;) {
    if (copy.exited !== undefined) {
      throw new Error(
        `the app stopped before it served (${copy.exited}):\n${copy.output}`
      );
    }
    try {
      const response = await fetch(url, {
        redirect: 'manual',
        signal: AbortSignal.timeout(10_000),
      });
      return {
        status: response.status,
        location: response.headers.get('location'),
        body: await response.text(),
      };
    } catch (error) {
      if (Date.now() > deadline) {
        throw new Error(`no answer from ${url} in time:\n${copy.output}`, {
          cause: error,
        });
      }
      await new Promise((done) => setTimeout(done, 250));
    }
  }
}

/** Two copies of an app that signs people in, each a client of its own realm. */
async function checkSignIn() {
  // A key made for this run alone. The image runs as a user of its own, which
  // must read the file.
  const directory = mkdtempSync(join(tmpdir(), 'qauth-two-hosts-'));
  cleanups.push(() => rmSync(directory, { recursive: true, force: true }));
  chmodSync(directory, 0o755);
  const keyFile = join(directory, 'client-key.json');
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  writeFileSync(
    keyFile,
    JSON.stringify({ ...privateKey.export({ format: 'jwk' }), alg: 'ES256' })
  );
  chmodSync(keyFile, 0o644);

  const copies = [];
  for (const [index, host] of HOSTS.entries()) {
    const clientId = `two-hosts-${index + 1}`;
    const issuer = await signInRealm(host, clientId);
    const port = await freePort();
    const url = `http://${host}:${port}`;
    const secret = randomBytes(48).toString('base64');
    const realmId = randomUUID();
    const environment = kind.environment({
      issuer,
      clientId,
      keyFile,
      url,
      secret,
      realmId,
    });
    const process = start(index + 1, port, environment, directory);
    copies.push({ issuer, clientId, url, process });
  }
  const answers = await Promise.all(
    copies.map((copy) => answerOf(`${copy.url}/auth/login`, copy.process))
  );
  for (const [index, { status, location }] of answers.entries()) {
    console.log(
      `${copies[index].url}/auth/login: ${status}, ${location?.split('?')[0]}`
    );
  }
  return signInProblems(copies, answers);
}

/** Two copies of the ceremony app, each reading its own realm's Interaction API. */
async function checkCeremony() {
  const copies = [];
  for (const [index, host] of HOSTS.entries()) {
    const name = `Two hosts realm ${index + 1}`;
    const origin = await ceremonyRealm(host, name);
    const port = await freePort();
    const process = start(
      index + 1,
      port,
      kind.environment({ interactionApi: origin })
    );
    copies.push({ origin, name, url: `http://${host}:${port}`, process });
  }
  const answers = await Promise.all(
    copies.map((copy) =>
      answerOf(`${copy.url}/ui/interaction/${INTERACTION_ID}`, copy.process)
    )
  );
  for (const [index, { status }] of answers.entries()) {
    console.log(
      `${copies[index].url}, reading ${copies[index].origin}: ${status}`
    );
  }
  return ceremonyProblems(copies, answers);
}

let problems;
try {
  problems = await (kind.signsIn ? checkSignIn() : checkCeremony());
} catch (error) {
  problems = [error instanceof Error ? error.message : String(error)];
} finally {
  for (const cleanup of cleanups.reverse()) await cleanup();
}
for (const problem of problems) console.error(`two-hosts: ${app}: ${problem}`);
if (problems.length > 0) process.exit(1);
console.log(`two-hosts: one build of ${app} serves both realm hosts.`);
