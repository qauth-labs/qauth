import { z } from 'zod';

import {
  WEBAUTHN_ALGORITHMS,
  WEBAUTHN_TRANSPORTS,
} from '../webauthn/webauthn.types';

/**
 * The `credential_data` JSONB shape for `provider_type='webauthn'` rows
 * (ADR-017 Decision 14, issue #467). This module is its only owner, as
 * `password.provider.ts` is for password rows: nothing else may hand-roll the
 * object. `external_sub` is the credential id; everything else about the
 * passkey is here.
 *
 * Keys are snake_case, like every `credential_data` shape. Deliberately NOT
 * `.strict()`: a later change may add a sibling key, and today's binary must
 * keep reading the row then.
 */
export const webauthnCredentialDataSchema = z.object({
  /** The credential public key, a COSE_Key exactly as the authenticator wrote it, base64url. */
  public_key: z.string().min(1),
  /** Its COSE algorithm: EdDSA (-8), ES256 (-7) or RS256 (-257). */
  algorithm: z.union(WEBAUTHN_ALGORITHMS.map((alg) => z.literal(alg))),
  /** The highest signature counter seen (WebAuthn Level 3 §6.1.1). */
  sign_count: z.number().int().min(0).max(0xffff_ffff),
  /** The transports the client reported at registration, for `allowCredentials` hints. */
  transports: z.array(z.enum(WEBAUTHN_TRANSPORTS)),
  /** The BE flag at registration. Fixed for the credential's life (§6.1.3). */
  backup_eligible: z.boolean(),
  /** The BS flag as last seen: whether the passkey is synced now. */
  backed_up: z.boolean(),
  /** The authenticator's AAGUID as reported, unverified (no attestation is trusted). */
  aaguid: z.string(),
  /**
   * Whether the registration's authenticator data carried the
   * user-verification flag, which QAuth checked (WebAuthn Level 3 §7.1): a
   * passkey that is an account's primary identity proves it only with the
   * flag (ADR-015 Decision 8, #846). Every registration writes it from #846
   * on. It is absent on a passkey a release before that one registered, and
   * on one such a release rewrote at a sign-in, since its schema drops the
   * key: each of those was registered for sign-in, which requires the flag
   * and refuses an answer without it, so an absent key reads as checked.
   * Only `false` says the flag was not set.
   */
  user_verified: z.boolean().optional(),
  /** The RP ID the credential was created under. */
  rp_id: z.string().min(1),
  /** The WebAuthn user handle the credential was created for, base64url. */
  user_handle: z.string().min(1),
  /** The name the user gave the passkey, or `null`. */
  nickname: z.string().max(64).nullable(),
  /** Epoch milliseconds of the registration. */
  created_at: z.number().int(),
  /** Epoch milliseconds of the last accepted assertion, or `null`. */
  last_used_at: z.number().int().nullable(),
  /**
   * Epoch milliseconds of the last assertion whose counter did not grow past a
   * nonzero stored counter, or `null`. A signal that the authenticator may
   * have been cloned (§6.1.1); see `WebAuthnProvider.verify`.
   */
  sign_counter_regressed_at: z.number().int().nullable(),
});

export type WebAuthnCredentialData = z.infer<
  typeof webauthnCredentialDataSchema
>;

/** Longest nickname kept, in UTF-16 code units, as the stored schema counts them. */
export const WEBAUTHN_NICKNAME_MAX_LENGTH = 64;

/**
 * Tidy a user-given passkey name: trimmed, control characters removed, at most
 * {@link WEBAUTHN_NICKNAME_MAX_LENGTH} UTF-16 code units, the length the
 * stored `nickname` takes, cut between characters so no surrogate pair is
 * split (#1108: a name of emoji cut by characters outgrew the schema, and the
 * credential no longer parsed). Empty becomes `null`.
 */
export function normalisePasskeyNickname(
  nickname: string | null | undefined
): string | null {
  if (nickname === null || nickname === undefined) return null;
  // eslint-disable-next-line no-control-regex -- removing control characters is the point
  const cleaned = nickname.replace(/[\u0000-\u001f\u007f-\u009f]/gu, '').trim();
  if (cleaned === '') return null;
  let kept = '';
  for (const character of cleaned) {
    if (kept.length + character.length > WEBAUTHN_NICKNAME_MAX_LENGTH) break;
    kept += character;
  }
  return kept.trimEnd();
}
