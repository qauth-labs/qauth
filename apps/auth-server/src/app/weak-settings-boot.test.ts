/**
 * The boot and two weak settings a running deployment may have (#1864): the
 * real app starts with them, warns about each once, and no line it logs holds
 * the database password.
 *
 * The rules themselves are tested where they are, in `@qauth-labs/server-config`
 * (`schemas/password.test.ts`, `schemas/database.test.ts`). This file boots the
 * app of `./app.ts` as `error-handler-wiring.test.ts` does: with no database
 * and no Redis behind the URLs, so the connection checks fail and are logged
 * too, and without the boot steps that need a database.
 */
import { randomBytes } from 'node:crypto';
import { Writable } from 'node:stream';

import Fastify from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

/** The default of `docker-compose.yml` up to 0.3. */
const PUBLISHED_PASSWORD = 'qauth_dev_password';

const ENVIRONMENT: Record<string, string> = {
  NODE_ENV: 'production',
  LOG_LEVEL: 'trace',
  JWT_ISSUER: 'https://auth.example.com',
  KEK: randomBytes(32).toString('base64'),
  EMAIL_PROVIDER: 'mock',
  EMAIL_FROM_ADDRESS: 'no-reply@auth.example.com',
  ENABLE_SWAGGER: 'false',
  RATE_LIMIT_ENABLED: 'false',
  DATABASE_URL: `postgresql://qauth:${PUBLISHED_PASSWORD}@127.0.0.1:1/qauth`,
  REDIS_URL: 'redis://127.0.0.1:1',
  PASSWORD_MEMORY_COST: '1',
  PASSWORD_TIME_COST: '1',
};

/** Every `process.env` key this suite sets, with its value from before. */
const savedEnvironment = new Map<string, string | undefined>();

/** The lines the boot logged, as they were written. */
let lines: string[];

/** Whether the server got ready, and answered. */
let healthStatus: number | undefined;

beforeAll(async () => {
  for (const [key, value] of Object.entries(ENVIRONMENT)) {
    savedEnvironment.set(key, process.env[key]);
    process.env[key] = value;
  }
  // Only now: `config/env.ts` reads the environment when it loads.
  const [{ app }, { env }, { buildLoggerOptions }] = await Promise.all([
    import('./app'),
    import('../config/env'),
    import('../config/logger'),
  ]);

  const written: string[] = [];
  const stream = new Writable({
    write(chunk, _encoding, done) {
      written.push(String(chunk));
      done();
    },
  });
  const server = Fastify({
    logger: { ...(buildLoggerOptions(env) as object), stream },
    routerOptions: { ignoreTrailingSlash: true },
    // As in `error-handler-wiring.test.ts`: this hook's timeout is the bound.
    pluginTimeout: 0,
  });
  server.setValidatorCompiler(validatorCompiler);
  server.setSerializerCompiler(serializerCompiler);
  try {
    await server.register(app, {
      defaultRealmBoot: false,
      realmLookup: async () => undefined,
    });
    await server.ready();
    healthStatus = (await server.inject('/health')).statusCode;
  } finally {
    await server.close();
  }
  lines = written.join('').trim().split('\n');
  // The bound of `error-handler-wiring.test.ts`, which boots the same app: a
  // cold boot beside every other project's tests takes over a minute.
}, 180_000);

afterAll(() => {
  for (const [key, value] of savedEnvironment) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

/** The warnings about `variable`: pino writes level 40 for one. */
function warningsAbout(variable: string): string[] {
  return lines
    .map(
      (line) =>
        JSON.parse(line) as { level: number; variable?: string; msg: string }
    )
    .filter((line) => line.level === 40 && line.variable === variable)
    .map((line) => line.msg);
}

describe('a production boot with weak settings (#1864)', () => {
  it('starts', () => {
    expect(healthStatus).toBe(200);
  });

  it('warns once about the cost of a password hash', () => {
    expect(warningsAbout('PASSWORD_MEMORY_COST')).toEqual([
      expect.stringContaining(
        'PASSWORD_MEMORY_COST is 1 and PASSWORD_TIME_COST is 1, below'
      ),
    ]);
  });

  it('warns once about the published database password', () => {
    expect(warningsAbout('DATABASE_URL')).toEqual([
      expect.stringContaining(
        "DATABASE_URL holds a database password that QAuth's example files published"
      ),
    ]);
  });

  it('logs the database password nowhere, not in the failed connection either', () => {
    expect(lines.join('\n')).toContain(
      'Database connection test failed on ready'
    );
    for (const line of lines) expect(line).not.toContain(PUBLISHED_PASSWORD);
  });
});
