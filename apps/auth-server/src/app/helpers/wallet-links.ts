import {
  WALLET_PROVIDER_TYPE,
  walletCredentialDataSchema,
} from '@qauth-labs/fastify-plugin-federation';
import { DISPLAY_TEXT_PATTERN } from '@qauth-labs/shared-interaction-contract';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { readPage } from '../api-conventions/cursor';
import type { Page } from '../api-conventions/paging';
import {
  ownerCredentialStore,
  removeAccountCredential,
} from './credential-removal';
import type { EngineMailer } from './engine-mail';
import {
  endAfterLinkedAccountRemoval,
  endLinkedCodesAndFamilies,
} from './linked-account-endings';
import { endSignInsInProgress } from './password-change-cutoff';
import type { RealmRow } from './request-realm';
import { tellAccount } from './security-notice';

/**
 * THE ACCOUNT'S WALLETS (#1507; ADR-009, ADR-020 Appendix "Wallets"): the
 * wallet credentials linked to an account, as its owner lists and removes
 * them through the account API (`routes/account/wallets.ts`). Linking one is
 * the wallet link ceremony's work (`wallet-link-flow.ts`).
 *
 * A wallet binding says what kind of credential was presented and who issued
 * it, never a claim of it (`walletCredentialDataSchema`), so that is what the
 * list says too: neither the binding's digest nor the identifier the account
 * is found by leaves the server.
 */

/** The longest credential type or issuer the list shows: the contract's bound. */
const SHOWN_MAX_LENGTH = 512;

/** A value the account API can show: the contract's display text. */
const DISPLAY_TEXT = new RegExp(DISPLAY_TEXT_PATTERN, 'u');

/** One linked wallet, as the account API lists it. */
export interface LinkedWallet {
  readonly id: string;
  /** The presented credential's type, when it can be shown. */
  readonly credentialType?: string;
  /** Its validated issuer, when it can be shown. */
  readonly issuer?: string;
  /** When it was linked, or last linked again, in epoch milliseconds. */
  readonly linkedAt: number;
}

/** `value` when a page can show it as text. */
function shown(value: string): string | undefined {
  return value.length <= SHOWN_MAX_LENGTH && DISPLAY_TEXT.test(value)
    ? value
    : undefined;
}

/** What the list says of a wallet's credential row. */
export function linkedWalletOf(row: {
  readonly id: string;
  readonly credentialData: unknown;
  readonly createdAt: number;
}): LinkedWallet {
  const data = walletCredentialDataSchema.safeParse(row.credentialData);
  // A row this version cannot read is still a way into the account: it is
  // listed, and can be removed, by what is known of it.
  if (!data.success) return { id: row.id, linkedAt: row.createdAt };
  const credentialType = shown(data.data.credential_type);
  const issuer = shown(data.data.issuer);
  return {
    id: row.id,
    ...(credentialType === undefined ? {} : { credentialType }),
    ...(issuer === undefined ? {} : { issuer }),
    linkedAt: data.data.enrolled_at,
  };
}

/**
 * One page of the wallets of `userId`, newest first by when each was first
 * linked and then by id, so linking one again moves none. An account holds
 * few, so the list is read whole and paged here.
 */
export async function pageLinkedWallets(
  fastify: Pick<FastifyInstance, 'repositories'>,
  realmId: string,
  userId: string,
  page: {
    readonly list: string;
    readonly limit: number;
    readonly cursor: string | undefined;
  }
): Promise<Page<LinkedWallet>> {
  const rows = (
    await fastify.repositories.userCredentials.findAllByUserId(userId)
  )
    .filter(
      (credential) =>
        credential.realmId === realmId &&
        credential.providerType === WALLET_PROVIDER_TYPE
    )
    .sort(
      (a, b) =>
        b.createdAt - a.createdAt || (a.id < b.id ? 1 : a.id > b.id ? -1 : 0)
    );
  return readPage<(typeof rows)[number], LinkedWallet>(
    {
      list: page.list,
      limit: page.limit,
      cursor: page.cursor,
      position: (row) => ({ at: row.createdAt, id: row.id }),
      item: linkedWalletOf,
    },
    async ({ limit, after }) =>
      rows
        .filter(
          (row) =>
            after === undefined ||
            row.createdAt < after.at ||
            (row.createdAt === after.at && row.id < after.id)
        )
        .slice(0, limit)
  );
}

/** What {@link unlinkWallet} did. */
export type UnlinkWalletResult =
  | { readonly kind: 'unlinked' }
  /** No wallet of the account has that id: another account's reads the same. */
  | { readonly kind: 'not_found' }
  /** The wallet is the account's last way to sign in. */
  | { readonly kind: 'last_credential' };

/**
 * Remove the wallet `credentialId` from the account `userId`. Its caller, the
 * account API, has checked a fresh sign-in and refused an act-chain token.
 * The removal is `credential-removal`'s, as an upstream identity's is
 * (`unlinkUpstreamIdentity`): under the account's lock, refused for its last
 * way in, with `user.wallet_unlinked` in the same transaction. The account's
 * other sessions, codes and refresh tokens end with it
 * (`linked-account-endings.ts`), and the owner is told by email after it.
 */
export async function unlinkWallet(
  fastify: FastifyInstance,
  request: FastifyRequest,
  input: {
    readonly realm: RealmRow;
    readonly userId: string;
    readonly credentialId: string;
    /** The browser session the removal was made in, which stays signed in. */
    readonly exceptSid?: string;
    readonly mailer: EngineMailer;
  }
): Promise<UnlinkWalletResult> {
  const account = { realmId: input.realm.id, userId: input.userId };
  const outcome = await fastify.db.transaction(async (tx) => {
    const removal = await removeAccountCredential(
      fastify,
      request,
      tx,
      account,
      ownerCredentialStore(fastify, account, tx),
      { type: 'wallet', id: input.credentialId },
      { lastWayIn: true, secondFactorRequired: false, event: { actor: 'user' } }
    );
    if (removal.kind === 'removed') {
      await endLinkedCodesAndFamilies(
        fastify,
        { ...account, upstream: null },
        tx
      );
      // Last, under the account's lock: a sign-in that waits for it to bind a
      // factor finds the cutoff.
      await endSignInsInProgress(fastify, account.realmId, account.userId);
    }
    return removal;
  });
  if (outcome.kind === 'second_factor_required') {
    throw new Error('the removal of a wallet refused it as a second factor');
  }
  if (outcome.kind !== 'removed') return outcome;
  await endAfterLinkedAccountRemoval(
    fastify,
    { ...account, upstream: null },
    input.exceptSid
  );
  await tellAccount(fastify, input.mailer, input.realm, input.userId, {
    template: 'wallet_unlinked',
  });
  return { kind: 'unlinked' };
}
