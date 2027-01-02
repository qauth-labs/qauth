import type { CredentialAdapterInstallationNotice } from './adapter.js';
import {
  CREDENTIAL_ADAPTER_CONTRACT,
  CREDENTIAL_ADAPTER_CONTRACT_NAME,
  CREDENTIAL_ADAPTER_NAME_PATTERN,
} from './contract.js';

/**
 * A permission in an adapter's strings, as an agent's rights hold one.
 *
 * @internal
 * @experimental
 */
export const CREDENTIAL_ADAPTER_PERMISSION_PATTERN = /^[!-~]{1,128}$/;

/**
 * The static checks of the credential adapter contract (#1657): what an adapter
 * must be before QAuth calls it. The test kit runs them first.
 *
 * @experimental
 */

/** The functions of `ownIdentities`: an adapter has every one, or no `ownIdentities`. */
const OWN_IDENTITY_FUNCTIONS = [
  'identify',
  'readAccount',
  'listInstallations',
  'removeInstallation',
] as const;

/** What each member of an installation notice must be. */
const NOTICE_MEMBERS: Readonly<
  Record<
    keyof CredentialAdapterInstallationNotice,
    { readonly pattern: RegExp; readonly rule: string }
  >
> = {
  signatureHeader: {
    pattern: /^[a-z0-9][a-z0-9-]{0,63}$/,
    rule: 'the name of a header in lower case',
  },
  signaturePrefix: {
    pattern: /^[!-~]{0,32}$/,
    rule: "what stands before the signature, such as sha256=, or ''",
  },
  algorithm: { pattern: /^hmac-sha256$/, rule: 'hmac-sha256' },
  installationIdMember: {
    pattern:
      /^[A-Za-z][A-Za-z0-9_-]{0,63}(?:\.[A-Za-z][A-Za-z0-9_-]{0,63}){0,7}$/,
    rule: 'the path of a member of the body, such as installation.id',
  },
};

/**
 * Every static problem of `value` as a `CredentialAdapter`, one sentence each;
 * empty when there is none.
 *
 * @experimental
 */
export function credentialAdapterProblems(value: unknown): string[] {
  if (!isRecord(value)) return ['it is not an object'];
  const problems = [
    ...credentialAdapterContractProblems(value['contract']),
    ...credentialAdapterNameProblems(value['name']),
  ];
  const schema = value['configSchema'];
  if (!isRecord(schema) || typeof schema['safeParse'] !== 'function') {
    problems.push('configSchema must be a Zod schema');
  }
  problems.push(
    ...credentialAdapterDeletableProblems(value['deletable']),
    ...impliedPermissionsProblems(value['impliedPermissions'])
  );
  for (const member of [
    'origins',
    'resolveResource',
    'vend',
    'deleteCredential',
  ]) {
    if (typeof value[member] !== 'function')
      problems.push(`${member} must be a function`);
  }
  problems.push(...ownIdentitiesProblems(value['ownIdentities']));
  return problems;
}

/**
 * The problems of `contract` as the contract an adapter or a manifest declares:
 * none when it is {@link CREDENTIAL_ADAPTER_CONTRACT}.
 *
 * @internal
 * @experimental
 */
export function credentialAdapterContractProblems(contract: unknown): string[] {
  if (contract === CREDENTIAL_ADAPTER_CONTRACT) return [];
  if (
    typeof contract === 'string' &&
    contract.startsWith(`${CREDENTIAL_ADAPTER_CONTRACT_NAME}/`)
  ) {
    return [
      `it is written against the contract ${contract.slice(0, 64)}, and this version of QAuth implements ${CREDENTIAL_ADAPTER_CONTRACT}`,
    ];
  }
  return [`contract must be ${CREDENTIAL_ADAPTER_CONTRACT}`];
}

/**
 * The problems of `name` as an adapter's name.
 *
 * @internal
 * @experimental
 */
export function credentialAdapterNameProblems(name: unknown): string[] {
  return typeof name === 'string' && CREDENTIAL_ADAPTER_NAME_PATTERN.test(name)
    ? []
    : [
        'name must be 1 to 32 lower-case letters, digits and hyphens, and start with no hyphen',
      ];
}

/**
 * The problems of `deletable`, of an adapter or its manifest.
 *
 * @internal
 * @experimental
 */
export function credentialAdapterDeletableProblems(
  deletable: unknown
): string[] {
  return typeof deletable === 'boolean'
    ? []
    : ['deletable must be true or false'];
}

function impliedPermissionsProblems(implied: unknown): string[] {
  return implied === undefined ||
    (Array.isArray(implied) &&
      implied.every(
        (entry) =>
          typeof entry === 'string' &&
          CREDENTIAL_ADAPTER_PERMISSION_PATTERN.test(entry)
      ))
    ? []
    : [
        'impliedPermissions must list permissions, each 1 to 128 printable ASCII characters without spaces',
      ];
}

function ownIdentitiesProblems(own: unknown): string[] {
  if (own === undefined) return [];
  if (!isRecord(own)) return ['ownIdentities must be an object'];
  const problems = OWN_IDENTITY_FUNCTIONS.filter(
    (member) => typeof own[member] !== 'function'
  ).map(
    (member) =>
      `ownIdentities.${member} must be a function: an adapter has all of ownIdentities, or none`
  );
  return [...problems, ...noticeProblems(own['installationNotice'])];
}

/**
 * The notice is data QAuth acts on, so a member it does not know is refused: a
 * signature checked another way than the adapter says would never match.
 */
function noticeProblems(notice: unknown): string[] {
  const at = 'ownIdentities.installationNotice';
  if (notice === undefined) return [];
  if (!isRecord(notice)) return [`${at} must be an object`];
  return [
    ...Object.entries(NOTICE_MEMBERS).flatMap(([member, { pattern, rule }]) => {
      const value = notice[member];
      return typeof value === 'string' && pattern.test(value)
        ? []
        : [`${at}.${member} must be ${rule}`];
    }),
    ...Object.keys(notice)
      .filter((member) => !Object.hasOwn(NOTICE_MEMBERS, member))
      .map(
        (member) =>
          `${at} holds ${JSON.stringify(member.slice(0, 64))}, which is no member of a notice`
      ),
  ];
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null;
