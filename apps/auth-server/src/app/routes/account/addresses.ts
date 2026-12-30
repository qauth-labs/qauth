import { NotFoundError, TooManyRequestsError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';

import { familyTokenSecurity } from '../../api-conventions/family-documents';
import { rfc3339 } from '../../api-conventions/time';
import {
  type AccountAddresses,
  type AddressOwner,
  confirmAddressChange,
  readAddresses,
  startAddressChange,
} from '../../helpers/account-addresses';
import {
  AddressChangeConflictError,
  DisabledByRealmError,
  InsufficientUserAuthenticationError,
  InvalidCodeError,
} from '../../helpers/account-operation-errors';
import { accountOperation } from '../../helpers/account-operation-guard';
import { ACCOUNT_ROUTE_CONFIG } from '../../helpers/account-request-counts';
import type { EngineMailer } from '../../helpers/engine-mail';
import { createServerEmailCodeDigest } from '../../helpers/password-attempts';
import { requestRealm } from '../../helpers/request-realm';
import { tokenUserIdOf } from './token-subject';

/**
 * The account API's addresses (#690; ADR-020 §3, ADR-017 Decision 5, ADR-002,
 * ADR-019 Decision 7): the address the account signs in with and its contact
 * address, and the change of either with a code mailed to the new address
 * (`helpers/account-addresses.ts`).
 *
 *   GET  /addresses                    — the addresses
 *   POST /address-change               — start a change: a code to the new address
 *   POST /address-change/confirm       — complete it with the code
 *
 * A change needs a fresh sign-in with the account's strongest factor and
 * refuses an act-chain token (`accountOperation`). A realm whose
 * `accounts.allowIdentifierChange` is off keeps sign-in address changes for
 * an admin; a contact address stays the person's to change.
 */

/** An address as the contract's `emailAddress` states it; the server normalises it. */
const newAddressSchema = z
  .email()
  .max(254)
  .meta({ description: 'The new address.' });

const useSchema = z.enum(['sign_in', 'contact']).meta({
  description:
    'Which address changes: the one the account signs in with, or the contact address of an account that signs in without one.',
});

/** The addresses, as the contract's `Addresses` states them. */
const addressesSchema = z.strictObject({
  signInAddress: z.string().nullable().meta({
    description:
      'The address the account signs in with; `null` for an account with none, such as a passkey-only account.',
  }),
  contactAddress: z.string().nullable().meta({
    description:
      'Where notices go: the sign-in address, or a contact address added to an account without one; `null` when there is none.',
  }),
  signInAddressChange: z.enum(['allowed', 'blocked']).meta({
    description:
      'Whether the realm lets the person change the sign-in address (`blocked`: only an admin can).',
  }),
});

/** The start, as the contract's `AddressChangeRequest` states it. */
const addressChangeBodySchema = z.strictObject({
  use: useSchema,
  address: newAddressSchema,
});

type AddressChangeBody = z.infer<typeof addressChangeBodySchema>;

/** A started change, as the contract's `AddressChange` states it. */
const addressChangeSchema = z.strictObject({
  use: useSchema,
  expiresAt: z.iso
    .datetime()
    .meta({ description: 'When the mailed code lapses.' }),
});

/** The confirmation, as the contract's `AddressChangeConfirmRequest` states it. */
const addressChangeConfirmBodySchema = z.strictObject({
  code: z
    .string()
    .regex(/^[0-9]{8}$/)
    .meta({ description: 'The code mailed to the new address.' }),
});

type AddressChangeConfirmBody = z.infer<typeof addressChangeConfirmBodySchema>;

/** The account the token names, the client it came through and the session it names. */
function ownerOf(request: FastifyRequest): AddressOwner {
  const claims = request.jwtPayload;
  const sid = claims?.sid;
  return {
    realm: requestRealm(request),
    userId: tokenUserIdOf(request),
    clientId: claims?.clientId ?? null,
    ...(typeof sid === 'string' && sid.length > 0 ? { sid } : {}),
  };
}

function toAddresses(addresses: AccountAddresses) {
  return {
    signInAddress: addresses.signInAddress,
    contactAddress: addresses.contactAddress,
    signInAddressChange: addresses.signInAddressChange,
  };
}

export function registerAccountAddressRoutes(
  fastify: FastifyInstance,
  mailer: EngineMailer
): void {
  const deps = { mailer, digest: createServerEmailCodeDigest(fastify) };
  const read = accountOperation({
    operationId: 'account.addresses.get',
    operationClass: 'read',
    permission: 'addresses.read',
    freshAuthentication: 'none',
    actChain: 'accepted',
  });
  const change = {
    operationClass: 'write',
    permission: 'addresses.write',
    freshAuthentication: 'strongest-factor',
    actChain: 'refused',
  } as const;
  const start = accountOperation({
    operationId: 'account.addressChange.create',
    ...change,
  });
  const confirm = accountOperation({
    operationId: 'account.addressChange.confirm',
    ...change,
  });
  const tags = ['Account API'];

  fastify.get('/addresses', {
    preValidation: read.guard,
    schema: {
      description:
        "The token's account's addresses: the one it signs in with, its contact address, and whether the realm lets the person change the sign-in address. An account with a password signs in with its address, which is also its contact address; one without has the contact address a code proved, if any.",
      tags,
      security: familyTokenSecurity(),
      'x-qauth-stability': 'stable',
      ...read.schema,
      'x-qauth-errors': [401, 403],
      response: { 200: addressesSchema },
    },
    config: ACCOUNT_ROUTE_CONFIG,
    handler: async (request) => {
      const owner = ownerOf(request);
      return toAddresses(
        await readAddresses(fastify, owner.realm, owner.userId)
      );
    },
  });

  fastify.post<{ Body: AddressChangeBody }>('/address-change', {
    preValidation: start.guard,
    schema: {
      description:
        "Start changing the token's account's sign-in address (`use: sign_in`, an account with a password) or its contact address (`use: contact`, an account without one): an 8-digit code goes to the new address through the capped sender, valid ten minutes, and nothing changes until it is confirmed. The answer is the same, in body and timing, whether or not the new address is another account's sign-in address; that account's owner is told, and no code goes out. The other `use`, and the address the account has already, are 409 conflict; a realm that keeps sign-in address changes for an admin answers `use: sign_in` with 403 disabled_by_realm. A new start replaces one not yet confirmed. An account that has used up its answers for the day is 429 until they return. Needs a fresh sign-in with the account's strongest factor and refuses an act-chain token.",
      tags,
      security: familyTokenSecurity(),
      'x-qauth-stability': 'stable',
      ...start.schema,
      'x-qauth-errors': [400, 401, 403, 409, 429, 503],
      body: addressChangeBodySchema,
      response: { 202: addressChangeSchema },
    },
    config: ACCOUNT_ROUTE_CONFIG,
    handler: async (request, reply) => {
      const started = await startAddressChange(
        fastify,
        request,
        deps,
        ownerOf(request),
        {
          use: request.body.use,
          address: request.body.address,
        }
      );
      switch (started.kind) {
        case 'started':
          reply.code(202);
          return reply.send({
            use: started.use,
            expiresAt: rfc3339(started.expiresAt),
          });
        case 'conflict':
          throw new AddressChangeConflictError(started.reason);
        case 'blocked':
          throw new DisabledByRealmError('a sign-in address change');
        case 'capped':
          reply.header('Retry-After', String(started.retryAfterSeconds));
          throw new TooManyRequestsError(
            'Too many codes were asked for. Try again later.'
          );
      }
    },
  });

  fastify.post<{ Body: AddressChangeConfirmBody }>('/address-change/confirm', {
    preValidation: confirm.guard,
    schema: {
      description:
        "Complete the token's account's address change with the code mailed to the new address. A new sign-in address replaces the old one, verified, and the account's other browser sessions and refresh-token families end, the session the token names staying; a contact address is added or replaced, verified, and ends nothing. The old address, if any, is told. A wrong code is 400 invalid_code, and the fifth ends the change. An account has 15 answers in 24 hours over all its changes, right or wrong; past them the answer is 429 with Retry-After, and nothing is compared. No change started, or one that lapsed or ended, is 404; a realm that blocked sign-in address changes since the start answers 403 disabled_by_realm, and an address another account's password took since the start 409 conflict. Needs a fresh sign-in with the account's strongest factor and refuses an act-chain token.",
      tags,
      security: familyTokenSecurity(),
      'x-qauth-stability': 'stable',
      ...confirm.schema,
      'x-qauth-errors': [400, 401, 403, 404, 409, 429, 503],
      body: addressChangeConfirmBodySchema,
      response: { 200: addressesSchema },
    },
    config: ACCOUNT_ROUTE_CONFIG,
    handler: async (request, reply) => {
      const owner = ownerOf(request);
      const confirmed = await confirmAddressChange(
        fastify,
        request,
        deps,
        owner,
        request.body.code
      );
      switch (confirmed.kind) {
        case 'changed':
          return toAddresses(confirmed.addresses);
        case 'not_found':
          throw new NotFoundError('Address change of user', owner.userId);
        case 'invalid_code':
          throw new InvalidCodeError();
        case 'capped':
          reply.header('Retry-After', String(confirmed.retryAfterSeconds));
          throw new TooManyRequestsError(
            'Too many answers were given. Try again later.'
          );
        case 'blocked':
          throw new DisabledByRealmError('a sign-in address change');
        case 'conflict':
          throw new AddressChangeConflictError('address taken since the start');
        case 'signed_out':
          throw new InsufficientUserAuthenticationError(0);
      }
    },
  });
}
