import { z } from 'zod';

import type {
  CredentialAdapterAccount,
  CredentialAdapterIdentified,
  CredentialAdapterInstallation,
  CredentialAdapterResource,
  VendedCredential,
} from './adapter.js';
import { MAX_CREDENTIAL_ADAPTER_PROOF_BYTES } from './contract.js';

/**
 * What the answers of an adapter must be (#1657). The text rules are those of
 * the places an answer goes to: an id is compared and stored as text, and a
 * credential and a `git` user name go into a header and into the line-based
 * credential protocol of `git`, which a line break would forge a line in.
 *
 * @experimental
 */

const printable = (maxLength: number, what: string) =>
  z
    .string({ error: `must be ${what}, as text` })
    .regex(
      new RegExp(`^[!-~]{1,${maxLength}}$`),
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

/** A list without a repeated entry. */
const unique = (item: z.ZodType<string>) =>
  z
    .array(item, { error: 'must be a list' })
    .refine((values) => new Set(values).size === values.length, {
      error: 'must name each entry once',
    });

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
    account,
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

const vended = z
  .strictObject({
    credential: printable(8192, 'the credential'),
    expiresAt: z
      .int({ error: 'must be a time in epoch milliseconds' })
      .positive(),
    resourceIds: unique(platformId),
    permissions: unique(printable(128, 'a permission')),
    attribution: z.strictObject({ login, email }).nullable(),
    usage: z.strictObject({
      gitUsername: printable(255, 'a user name').nullable(),
      deletion: z
        .strictObject({
          method: z.enum(['DELETE', 'POST'], {
            error: 'must be DELETE or POST',
          }),
          url: z
            .string({ error: 'must be a URL' })
            .max(2048)
            .refine(isPlainHttpsUrl, {
              error:
                'must be an absolute https URL without credentials or a fragment',
            }),
        })
        .nullable(),
    }),
  })
  .refine(
    ({ credential, usage }) =>
      usage.deletion === null || !usage.deletion.url.includes(credential),
    {
      path: ['usage', 'deletion', 'url'],
      error: 'must not hold the credential: a URL is logged',
    }
  ) satisfies z.ZodType<VendedCredential>;

const ANSWERS = {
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
