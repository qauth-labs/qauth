import { z } from 'zod';

import type {
  CredentialAdapterAccount,
  CredentialAdapterIdentified,
  CredentialAdapterInstallation,
  CredentialAdapterResource,
  VendedCredential,
} from './adapter.js';
import { MAX_CREDENTIAL_ADAPTER_PROOF_BYTES } from './contract.js';
import { CREDENTIAL_ADAPTER_PERMISSION_PATTERN } from './validate.js';

/**
 * What the answers of an adapter must be (#1657). The text rules are those of
 * the places an answer goes to: an id is compared and stored as text, and a
 * credential and a `git` user name go into a header and into the line-based
 * credential protocol of `git`, which a line break would forge a line in.
 *
 * @experimental
 */

const printableText = (maxLength: number) =>
  new RegExp(`^[!-~]{1,${maxLength}}$`);

const printable = (maxLength: number, what: string) =>
  z
    .string({ error: `must be ${what}, as text` })
    .regex(
      printableText(maxLength),
      `must be ${what}: 1 to ${maxLength} printable ASCII characters without spaces`
    );

const platformId = printable(255, "the platform's id");

const shown = (maxLength: number, what: string) =>
  z
    .string({ error: `must be ${what}, as text` })
    .regex(
      new RegExp(`^[^\\p{C}\\p{Zl}\\p{Zp}]{1,${maxLength}}$`, 'u'),
      `must be ${what}: 1 to ${maxLength} characters, none of them a control or an invisible one`
    );

const login = shown(255, "the account's login");
const email = printable(320, "the account's address");

/** Whether `value` is an absolute `https` URL without credentials or a fragment. */
function isPlainHttpsUrl(value: string): boolean {
  const url = URL.canParse(value) ? new URL(value) : undefined;
  return (
    url?.protocol === 'https:' &&
    url.username === '' &&
    url.password === '' &&
    !value.includes('#')
  );
}

const GRANTED =
  "must be a list of text that names each entry once, or 'all' where the platform does not say what it granted";

/** What was granted: a list without a repeated entry, or everything. */
const granted = (entry: RegExp) =>
  z.union(
    [
      z.literal('all'),
      z
        .array(z.string().regex(entry, GRANTED), { error: GRANTED })
        .refine((values) => new Set(values).size === values.length, {
          error: GRANTED,
        }),
    ],
    { error: GRANTED }
  );

/** The `https` origins an adapter calls. */
const origins = z
  .array(
    z
      .string()
      .refine(
        (value) => isPlainHttpsUrl(value) && new URL(value).origin === value,
        { error: 'must be an https origin, such as https://api.code.example' }
      ),
    { error: 'must be a list' }
  )
  .min(1)
  .max(8);

const account = z.strictObject({
  id: platformId,
  login,
}) satisfies z.ZodType<CredentialAdapterAccount>;

const resource = z.strictObject({
  id: platformId,
  account,
  installationId: platformId,
}) satisfies z.ZodType<CredentialAdapterResource>;

const installations = z.array(
  z.strictObject({
    id: platformId,
    account: account.nullable(),
  }) satisfies z.ZodType<CredentialAdapterInstallation>,
  { error: 'must be a list' }
);

const identified = z.strictObject({
  upstreamId: platformId,
  externalId: platformId,
  login: login.nullable(),
  email: email.nullable(),
  proof: z
    .record(z.string(), z.json(), { error: 'must be an object of JSON data' })
    .refine(
      (proof) =>
        Buffer.byteLength(JSON.stringify(proof), 'utf8') <=
        MAX_CREDENTIAL_ADAPTER_PROOF_BYTES,
      {
        error: `must be at most ${MAX_CREDENTIAL_ADAPTER_PROOF_BYTES} bytes as JSON`,
      }
    ),
}) satisfies z.ZodType<CredentialAdapterIdentified>;

const EXPIRY = 'must be a time in epoch milliseconds, before the year 10000';
/** The last moment an RFC 3339 time can say, as the agent is told it in one. */
const LATEST_EXPIRY = Date.UTC(9999, 11, 31, 23, 59, 59, 999);

const vended = z
  .strictObject({
    credential: printable(8192, 'the credential'),
    expiresAt: z
      .int({ error: EXPIRY })
      .positive({ error: EXPIRY })
      .max(LATEST_EXPIRY, { error: EXPIRY }),
    resourceIds: granted(printableText(255)),
    permissions: granted(CREDENTIAL_ADAPTER_PERMISSION_PATTERN),
    attribution: z.strictObject({ login, email }).nullable(),
    usage: z.strictObject({
      gitUsername: printable(255, 'a user name')
        .refine((value) => !value.includes(':'), {
          error: 'must hold no colon, which ends a user name',
        })
        .nullable(),
      deletion: z
        .strictObject({
          method: z.enum(['DELETE', 'POST'], {
            error: 'must be DELETE or POST',
          }),
          url: printable(2048, 'a URL').refine(isPlainHttpsUrl, {
            error:
              'must be an absolute https URL without credentials or a fragment',
          }),
        })
        .nullable(),
    }),
  })
  .refine(
    ({ credential, usage: { deletion } }) =>
      deletion === null ||
      ![credential, encodeURIComponent(credential)].some((form) =>
        deletion.url.includes(form)
      ),
    {
      path: ['usage', 'deletion', 'url'],
      error: 'must not hold the credential: a URL is logged',
    }
  )
  .refine(({ credential, usage }) => usage.gitUsername !== credential, {
    path: ['usage', 'gitUsername'],
    error: 'must not be the credential: a user name is logged',
  }) satisfies z.ZodType<VendedCredential>;

const ANSWERS = {
  origins,
  resolveResource: resource,
  vend: vended,
  identify: identified,
  readAccount: account,
  listInstallations: installations,
};

type Answers = typeof ANSWERS;

/**
 * What a member of an adapter answered, read once and held to the contract: the
 * answer as a copy, or every problem of it, one sentence each. A problem names
 * the member it is about and never holds a value, which may be the credential.
 *
 * @internal
 * @experimental
 */
export function readAnswer<TMember extends keyof Answers>(
  member: TMember,
  answer: unknown
):
  | { readonly answer: z.output<Answers[TMember]> }
  | { readonly problems: readonly string[] } {
  const schema: z.ZodType = ANSWERS[member];
  const read = schema.safeParse(answer);
  if (read.success) return { answer: read.data as z.output<Answers[TMember]> };
  return {
    problems: read.error.issues.map((issue) => {
      const path = issue.path.map(String).join('.');
      const message =
        issue.code === 'unrecognized_keys'
          ? 'holds a member the contract does not name'
          : issue.message;
      return `${member}() answered ${path === '' ? 'something else than the contract asks' : path}: ${message}`;
    }),
  };
}
