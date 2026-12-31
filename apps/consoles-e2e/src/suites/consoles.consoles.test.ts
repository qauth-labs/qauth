import { readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

import {
  afterAll,
  beforeAll,
  describe,
  expect,
  it,
  onTestFailed,
} from 'vitest';

import { Checkout, dockerProblem, run } from '../checkout';
import {
  ADMIN_SDK_PAGE,
  CONSOLES_PAGE,
  onCi,
  record,
  RESOURCE_GUARD_PAGE,
  RUN_RECORD,
  WALKTHROUGH,
  WORKSPACE_ROOT,
} from '../config';
import { blocksOf, stackCommandsOf, stepsOf } from '../page-commands';
import { Person } from '../person';

/**
 * The docs page operate/consoles, step by step (#1601): each command of its
 * walkthrough as the page shows it, on an empty checkout, then the sign-in to
 * both consoles in a browser that holds a passkey. Last, on the same stack, the
 * commands of the SDK pages that send a file into it (#1844). The tests run in
 * order, each on what the one before it left, and the first failure ends the
 * run.
 */

const ADMIN_CONSOLE = 'http://localhost:3004';
const ACCOUNT_CONSOLE = 'http://127.0.0.1:3003';

/** The settings the page writes to `.env` for the auth server. */
const SWITCHES = {
  ADMIN_API_ENABLED: 'true',
  ADMIN_API_BASE_URL: 'http://127.0.0.1:3002',
  DPOP_ENABLED: 'true',
  WEBAUTHN_ENABLED: 'true',
};

/** Steps 1 to 5 are commands; step 6 is the sign-in. */
const COMMAND_STEPS = 5;

/** The first `up` builds the images from source. */
const BUILD_TIMEOUT_MS = 30 * 60_000;

const say = (line: string): void => console.info(`consoles-e2e: ${line}`);

const problem = await dockerProblem();
if (problem !== undefined) {
  if (onCi(process.env)) throw new Error(problem);
  say(`skipped. ${problem}`);
}

describe.skipIf(problem !== undefined)(
  'the consoles page, on an empty checkout',
  () => {
    let checkout: Checkout | undefined;
    let person: Person | undefined;
    let enrolmentLink = '';

    /** The checkout, with the stack's state printed when the test fails. */
    function stack(): Checkout {
      const own = checkout;
      if (own === undefined) throw new Error('the checkout was not made');
      onTestFailed(async () => say(await own.report()), 120_000);
      return own;
    }

    function browser(): Person {
      if (person === undefined) throw new Error('no browser was opened');
      return person;
    }

    /** The operator realm's id, as step 4 wrote it to `.env`. */
    async function operatorRealmId(): Promise<string> {
      const line = await stack().shell(
        'sed -n "s/^ADMIN_CONSOLE_REALM_ID=//p" .env'
      );
      const id = line.stdout.trim();
      if (!/^[0-9a-f-]{36}$/.test(id))
        throw new Error(`.env names no operator realm: "${id}"`);
      return id;
    }

    beforeAll(async () => {
      rmSync(join(WORKSPACE_ROOT, RUN_RECORD), { force: true });
      if (onCi(process.env)) {
        const install =
          'pnpm exec playwright install --with-deps chromium-headless-shell';
        const installed = await run('bash', ['-c', install], {
          cwd: WORKSPACE_ROOT,
          env: process.env,
          timeoutMs: 10 * 60_000,
        });
        if (installed.code !== 0)
          throw new Error(`${install} failed: ${installed.stderr}`);
      }
      person = await Person.open();

      const created = await Checkout.create();
      const conflicts = await created.conflicts();
      if (conflicts.length > 0) {
        await created.remove();
        throw new Error(
          `the page's stack cannot start here: ${conflicts.join('; ')}`
        );
      }
      checkout = created;
    }, 15 * 60_000);

    afterAll(async () => {
      await person?.close();
      if (checkout === undefined) return;
      if (process.env['QAUTH_E2E_KEEP'] === '1')
        say(`left running in ${checkout.directory}`);
      else await checkout.remove();
    }, 6 * 60_000);

    it('starts with every switch unset on the auth server', async () => {
      const { services } = await stack().config('.env.docker.example');
      const environment = services['auth-server']?.environment;
      for (const name of Object.keys(SWITCHES)) {
        // The bare form: named, with no value, so the server keeps its default.
        expect(environment, name).toHaveProperty(name);
        expect(environment?.[name] ?? null, name).toBeNull();
      }
    });

    it(
      'runs each command of the page',
      async () => {
        const own = stack();
        const steps = stepsOf(
          readFileSync(join(WORKSPACE_ROOT, CONSOLES_PAGE), 'utf8'),
          WALKTHROUGH
        );
        let output = '';
        for (const step of steps.slice(0, COMMAND_STEPS)) {
          for (const command of step.commands) {
            const started = Date.now();
            const result = await own.shell(command, BUILD_TIMEOUT_MS);
            if (result.code !== 0) {
              throw new Error(
                `"${step.title}" failed (${result.code}):\n${command}\n${result.stderr.slice(-8_000)}`
              );
            }
            record(
              `${step.title}: done in ${Math.round((Date.now() - started) / 1000)} s`
            );
            output = result.stdout;
          }
        }
        // The last command prints the first admin's link.
        const link =
          /http:\/\/localhost:3000\/ui\/admin-enrolment#token=\S+/.exec(
            output
          )?.[0];
        if (link === undefined)
          throw new Error('the last command printed no enrolment link');
        enrolmentLink = link;
      },
      BUILD_TIMEOUT_MS + 10 * 60_000
    );

    it('passes the switches of .env on to the auth server', async () => {
      const { services } = await stack().config('.env');
      expect(services['auth-server']?.environment).toMatchObject(SWITCHES);
    });

    it('answers the admin API to the consoles alone', async () => {
      const own = stack();
      // The operator realm, which the admin console's overview reads.
      const path = `/admin/v1-rc.0/realms/${await operatorRealmId()}`;
      const probe = (url: string) =>
        `fetch('${url}').then((r) => console.log(r.status), (e) => console.log(e.cause?.code))`;

      // In the consoles' namespace it answers, and asks for a token.
      for (const service of ['auth-server', 'admin-console']) {
        const inside = await own.compose(
          ...[
            'exec',
            '-T',
            service,
            'node',
            '-e',
            probe(`http://127.0.0.1:3002${path}`),
          ]
        );
        expect(inside.trim(), service).toBe('401');
        record(
          `the admin API answers ${inside.trim()} without a token in the ${service} container`
        );
      }
      // Another container of the network is refused.
      const beside = await own.compose(
        ...[
          'exec',
          '-T',
          'ceremony-app',
          'node',
          '-e',
          probe(`http://auth-server:3002${path}`),
        ]
      );
      expect(beside.trim()).toBe('ECONNREFUSED');
      record(
        `the admin API's port answers ${beside.trim()} in the ceremony-app container`
      );

      // No published port leads to it: not by the containers' own list...
      const containers = await own.containers();
      const published = (service: string) =>
        (
          containers.find((container) => container.Service === service)
            ?.Publishers ?? []
        )
          .filter((port) => port.PublishedPort !== 0)
          .map((port) => `${port.URL}:${port.PublishedPort}:${port.TargetPort}`)
          .sort();
      expect(published('auth-server')).toEqual([
        '127.0.0.1:3003:3003',
        '127.0.0.1:3004:3004',
      ]);
      expect(published('admin-console')).toEqual([]);
      expect(published('account-console')).toEqual([]);
      // ...and not by asking each one.
      for (const port of [3000, 3001, 3002, 3003, 3004]) {
        const response = await fetch(`http://127.0.0.1:${port}${path}`, {
          redirect: 'manual',
        });
        expect(response.status, `port ${port}`).not.toBe(200);
        expect(response.status, `port ${port}`).not.toBe(401);
        record(
          `port ${port} of the host answers ${response.status} on the admin API's path`
        );
      }
    });

    it('enrols the first admin from the link the page has them open', async () => {
      stack();
      expect(await browser().enrol(enrolmentLink)).toEqual(['passkey']);
      record('the first admin has a passkey');
    });

    it('signs the admin in to the admin console with the passkey', async () => {
      stack();
      // As the page says it: the passkey, the recovery codes, the consent.
      expect(await browser().signIn(ADMIN_CONSOLE)).toEqual([
        'passkey',
        'recovery codes',
        'consent',
      ]);

      // The overview shows the operator realm as the admin API returned it.
      const overview = await browser().text();
      expect(overview).toContain(await operatorRealmId());
      expect(overview).toContain('master');
      expect(overview).toContain('http://localhost:3000');
      record(
        `signed in to the admin console at ${browser().page.url()}:\n${overview}`
      );
    });

    it('signs the same account in to the account console, beside the admin console', async () => {
      stack();
      const { page } = browser();
      const asked = await browser().signIn(ACCOUNT_CONSOLE);
      record(
        `signed in to the account console, asked for: ${asked.join(', ') || 'nothing'}`
      );

      // The account that signed in to the admin console a moment ago.
      await page.goto(`${ACCOUNT_CONSOLE}/connected-apps`);
      expect(await browser().text()).toContain('Admin console');

      // The consoles are on two host names, so neither signed the other out.
      await page.goto(ADMIN_CONSOLE);
      expect(page.url()).toBe(`${ADMIN_CONSOLE}/`);
    });

    /** Run what an SDK page has an operator run in the stack, and return and record what it printed. */
    async function runSdkPage(path: string): Promise<string> {
      const commands = stackCommandsOf(
        readFileSync(join(WORKSPACE_ROOT, path), 'utf8')
      );
      expect(commands, path).not.toEqual([]);
      let output = '';
      for (const command of commands) {
        const result = await stack().shell(command);
        const printed = `${result.stdout}${result.stderr}`
          // The seed prints a new client's secret, which no log needs.
          .replace(/^(\s+secret:\s+)\S+$/gm, '$1(left out)')
          .trim();
        if (result.code !== 0) {
          throw new Error(
            `a command of ${path} failed (${result.code}):\n${command}\n${printed}`
          );
        }
        record(`the commands of ${path}:\n${command}\n\n${printed}\n`);
        output += printed;
      }
      return output;
    }

    it('registers the client of the resource guard page with its commands', async () => {
      const manifest = blocksOf(
        readFileSync(join(WORKSPACE_ROOT, RESOURCE_GUARD_PAGE), 'utf8')
      ).find(({ title }) => title === 'api-caller.json');
      if (manifest === undefined)
        throw new Error('the page shows no api-caller.json');
      writeFileSync(
        join(stack().directory, 'api-caller.json'),
        `${manifest.text}\n`
      );
      expect(await runSdkPage(RESOURCE_GUARD_PAGE)).toMatch(
        /1 created[^]*^ {2}api-caller$/m
      );
    });

    it('creates the service account of the admin SDK page with its commands', async () => {
      // The page's own program makes the key pair and writes both halves.
      const program = blocksOf(
        readFileSync(join(WORKSPACE_ROOT, ADMIN_SDK_PAGE), 'utf8')
      ).find(({ text }) => text.includes("'svc-drift-check.jwks.json'"));
      if (program === undefined)
        throw new Error('the page shows no program that makes the key pair');
      writeFileSync(join(stack().directory, 'make-key.mjs'), program.text);
      const made = await stack().shell('node make-key.mjs');
      expect(made.code, made.stderr).toBe(0);
      expect(await runSdkPage(ADMIN_SDK_PAGE)).toContain(
        'Created the service account "svc-drift-check"'
      );
    });
  }
);
