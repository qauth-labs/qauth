/**
 * The `kekRef` of a data key the PKCS#11 provider wrapped (ADR-019 Decision 9,
 * #579): the HSM key's label and the version that wrapped it,
 * `pkcs11:<label>#<version>`, for example `pkcs11:qauth-kek#01`.
 *
 * The version is the key's `CKA_ID`, in lowercase hex. Each version of the KEK
 * is its own AES key on the token, under the same label and a `CKA_ID` of its
 * own; the provider wraps under the highest one and unwraps under the one a
 * row names. A KEK rotation (#545) finds the rows wrapped under an older
 * version and re-wraps them to the newest.
 *
 * The token's serial number and the slot are deliberately not part of it: an
 * HSM cluster serves the same key from every member, and a replacement token
 * restored from a backup holds the same key, so the rows must keep opening.
 * Two unrelated tokens with the same label and ID therefore give the same
 * `kekRef`; a row from the wrong one fails to decrypt (`KEY_DECRYPTION_FAILED`).
 *
 * Both parts are identifiers, not secrets: safe to store and to log.
 */

const PREFIX = 'pkcs11:';
const SEPARATOR = '#';

/** The longest `CKA_ID` a `kekRef` holds, in bytes. */
export const MAX_KEY_ID_BYTES = 64;

/** A version as a `kekRef` holds it: the `CKA_ID` in lowercase hex. */
const VERSION = new RegExp(`^(?:[0-9a-f]{2}){1,${MAX_KEY_ID_BYTES}}$`);

/** What a `kekRef` names. */
export interface ParsedKekRef {
  /** The key's `CKA_LABEL`. */
  readonly label: string;
  /** The key's `CKA_ID`, in lowercase hex. */
  readonly version: string;
}

/**
 * The `kekRef` of a data key wrapped by the version `keyId` of the key
 * labelled `label`.
 *
 * @throws RangeError when `keyId` is empty or longer than {@link MAX_KEY_ID_BYTES}
 */
export function formatKekRef(label: string, keyId: Uint8Array): string {
  if (keyId.length === 0 || keyId.length > MAX_KEY_ID_BYTES) {
    throw new RangeError(
      `A key version (CKA_ID) is 1 to ${MAX_KEY_ID_BYTES} bytes`
    );
  }
  return `${PREFIX}${label}${SEPARATOR}${Buffer.from(keyId).toString('hex')}`;
}

/** Split a `kekRef` into its label and version, or `undefined` when it is not one of this provider's. */
export function parseKekRef(kekRef: string): ParsedKekRef | undefined {
  if (!kekRef.startsWith(PREFIX)) return undefined;
  const at = kekRef.lastIndexOf(SEPARATOR);
  if (at <= PREFIX.length) return undefined;
  const version = kekRef.slice(at + SEPARATOR.length);
  if (!VERSION.test(version)) return undefined;
  return { label: kekRef.slice(PREFIX.length, at), version };
}
