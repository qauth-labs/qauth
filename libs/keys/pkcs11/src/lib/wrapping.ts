import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

import { KeyDecryptionError } from '@qauth-labs/server-keys';
import { DATA_KEY_BYTES } from '@qauth-labs/server-keys/custody';

import type { AesGCM, Mechanism, Template } from './binding';
import {
  isSessionLost,
  mayBeRefusedCiphertext,
  Pkcs11CallError,
  pkcs11CallError,
  Pkcs11SessionRetiredError,
} from './errors';
import { call, callAsync, type KeyVersion, type SessionContext } from './hsm';
import type { Pkcs11Mechanism } from './settings';

/**
 * How a data key is wrapped under a version of the HSM key (ADR-019
 * Decision 9, #579). The first byte of the stored bytes names the format, so
 * an unwrap reads both, whichever mechanism the provider wraps with.
 *
 * `0x01`, AES-GCM (`CKM_AES_GCM`), the default:
 *
 *     0x01 || IV (12 bytes) || AES-256-GCM(data key) (32 bytes) || tag (16 bytes)
 *
 * The HSM authenticates `0x01 || encodeKeyAad(aad)` as the GCM additional
 * data, so the bytes open only for the key they were wrapped for. The IV is
 * random, drawn by the signer.
 *
 * `0x02`, AES key wrap (`CKM_AES_KEY_WRAP`, RFC 3394), the fallback for an
 * HSM without AES-GCM:
 *
 *     0x02 || AES-KW(data key || SHA-256(0x02 || encodeKeyAad(aad))) (72 bytes)
 *
 * Key wrap takes no associated data, so the provider binds it itself: the
 * digest of the associated data is wrapped with the data key, and an unwrap
 * that does not find the digest of the associated data it was given refuses
 * the bytes. Key wrap's own integrity check covers all 64 bytes, so the digest
 * cannot be changed or moved to another data key without the HSM refusing the
 * unwrap. The difference from AES-GCM: the HSM checks the wrap but not the
 * associated data, which the signer compares after the unwrap; and the data key
 * and the digest are, for a moment, a session object inside the HSM (created
 * to be wrapped, or by the unwrap, and destroyed straight after).
 */

export const FORMAT_AES_GCM = 0x01;
export const FORMAT_AES_KEY_WRAP = 0x02;

const IV_BYTES = 12;
const TAG_BYTES = 16;
const DIGEST_BYTES = 32;
/** AES key wrap adds one 8-byte integrity block. */
const KEY_WRAP_OVERHEAD = 8;

export const AES_GCM_WRAPPED_BYTES = 1 + IV_BYTES + DATA_KEY_BYTES + TAG_BYTES;
export const AES_KEY_WRAP_WRAPPED_BYTES =
  1 + DATA_KEY_BYTES + DIGEST_BYTES + KEY_WRAP_OVERHEAD;

/** The format of `wrapped`, or `undefined` when its first byte and length match neither. */
export function formatOf(wrapped: Uint8Array): Pkcs11Mechanism | undefined {
  if (wrapped.length === AES_GCM_WRAPPED_BYTES && wrapped[0] === FORMAT_AES_GCM)
    return 'aes-gcm';
  if (
    wrapped.length === AES_KEY_WRAP_WRAPPED_BYTES &&
    wrapped[0] === FORMAT_AES_KEY_WRAP
  ) {
    return 'aes-key-wrap';
  }
  return undefined;
}

function gcmMechanism(
  context: SessionContext,
  iv: Buffer,
  encodedAad: Buffer
): Mechanism {
  const { binding } = context;
  // `CK_GCM_PARAMS` of PKCS#11 2.40 and later, with `ulIvBits`.
  const parameter: AesGCM = {
    type: binding.CK_PARAMS_GCM,
    iv,
    ivBits: IV_BYTES * 8,
    aad: Buffer.concat([Buffer.from([FORMAT_AES_GCM]), encodedAad]),
    tagBits: TAG_BYTES * 8,
  };
  return { mechanism: binding.CKM_AES_GCM, parameter };
}

function aadDigest(encodedAad: Buffer): Buffer {
  return createHash('sha256')
    .update(Buffer.from([FORMAT_AES_KEY_WRAP]))
    .update(encodedAad)
    .digest();
}

/** The template of the short-lived session object that carries a data key and its digest. */
function payloadTemplate(context: SessionContext): Template {
  const { binding } = context;
  return [
    { type: binding.CKA_CLASS, value: binding.CKO_SECRET_KEY },
    { type: binding.CKA_KEY_TYPE, value: binding.CKK_GENERIC_SECRET },
    { type: binding.CKA_TOKEN, value: false },
    { type: binding.CKA_SENSITIVE, value: false },
    { type: binding.CKA_EXTRACTABLE, value: true },
  ];
}

/**
 * Destroy a session object that holds a data key. When the token refuses,
 * the session is retired: closing it destroys the object, and the call that
 * made it does not succeed on a session that still holds it.
 */
function destroy(context: SessionContext, handle: Buffer): void {
  try {
    context.pkcs11.C_DestroyObject(context.session, handle);
  } catch (error) {
    throw new Pkcs11SessionRetiredError(
      pkcs11CallError('C_DestroyObject', error)
    );
  }
}

/** Wrap `dataKey` under `key`, in the format of `mechanism`. */
export async function wrapDataKey(
  context: SessionContext,
  key: KeyVersion,
  mechanism: Pkcs11Mechanism,
  dataKey: Uint8Array,
  encodedAad: Buffer
): Promise<Uint8Array> {
  const { pkcs11, session } = context;
  if (mechanism === 'aes-gcm') {
    const iv = randomBytes(IV_BYTES);
    const plaintext = Buffer.from(dataKey);
    try {
      call('C_EncryptInit', () =>
        pkcs11.C_EncryptInit(
          session,
          gcmMechanism(context, iv, encodedAad),
          key.handle
        )
      );
      const sealed = await callAsync('C_Encrypt', () =>
        pkcs11.C_EncryptAsync(
          session,
          plaintext,
          Buffer.alloc(DATA_KEY_BYTES + TAG_BYTES + 16)
        )
      );
      if (sealed.length !== DATA_KEY_BYTES + TAG_BYTES) {
        throw pkcs11CallError(
          'C_Encrypt',
          new Error('returned an unexpected length')
        );
      }
      return Buffer.concat([Buffer.from([FORMAT_AES_GCM]), iv, sealed]);
    } finally {
      plaintext.fill(0);
    }
  }

  const payload = Buffer.concat([dataKey, aadDigest(encodedAad)]);
  let object: Buffer | undefined;
  try {
    object = call('C_CreateObject', () =>
      pkcs11.C_CreateObject(session, [
        ...payloadTemplate(context),
        { type: context.binding.CKA_VALUE, value: payload },
      ])
    );
    const created = object;
    const wrapped = await callAsync('C_WrapKey', () =>
      pkcs11.C_WrapKeyAsync(
        session,
        { mechanism: context.binding.CKM_AES_KEY_WRAP },
        key.handle,
        created,
        Buffer.alloc(AES_KEY_WRAP_WRAPPED_BYTES + 16)
      )
    );
    if (wrapped.length !== AES_KEY_WRAP_WRAPPED_BYTES - 1) {
      throw pkcs11CallError(
        'C_WrapKey',
        new Error('returned an unexpected length')
      );
    }
    return Buffer.concat([Buffer.from([FORMAT_AES_KEY_WRAP]), wrapped]);
  } finally {
    payload.fill(0);
    if (object !== undefined) destroy(context, object);
  }
}

/**
 * The error for a failed decryption or unwrap: the HSM refused the bytes
 * when the session still answers, else the call's own failure, which the
 * session reopens for when it says the session is gone.
 */
function refusal(context: SessionContext, failure: Pkcs11CallError): Error {
  if (!mayBeRefusedCiphertext(failure)) return failure;
  try {
    context.pkcs11.C_GetSessionInfo(context.session);
  } catch (error) {
    const lost = pkcs11CallError('C_GetSessionInfo', error);
    return isSessionLost(lost) ? lost : failure;
  }
  return new KeyDecryptionError({
    detail: 'the HSM refused the wrapped data key',
    cause: failure,
  });
}

/**
 * Unwrap `wrapped` under `key`.
 *
 * @throws KeyDecryptionError when the bytes do not open under the key and the
 *   associated data
 */
export async function unwrapDataKey(
  context: SessionContext,
  key: KeyVersion,
  wrapped: Uint8Array,
  encodedAad: Buffer
): Promise<Uint8Array> {
  const { pkcs11, session, binding } = context;
  const format = formatOf(wrapped);
  if (format === undefined)
    throw new KeyDecryptionError({ detail: 'malformed wrapped data key' });
  const bytes = Buffer.from(wrapped);

  if (format === 'aes-gcm') {
    const iv = bytes.subarray(1, 1 + IV_BYTES);
    call('C_DecryptInit', () =>
      pkcs11.C_DecryptInit(
        session,
        gcmMechanism(context, iv, encodedAad),
        key.handle
      )
    );
    let opened: Buffer;
    try {
      opened = await pkcs11.C_DecryptAsync(
        session,
        bytes.subarray(1 + IV_BYTES),
        Buffer.alloc(DATA_KEY_BYTES + TAG_BYTES + 16)
      );
    } catch (error) {
      throw refusal(context, pkcs11CallError('C_Decrypt', error));
    }
    if (opened.length !== DATA_KEY_BYTES) {
      opened.fill(0);
      throw new KeyDecryptionError({
        detail: 'the HSM returned a data key of the wrong length',
      });
    }
    return opened;
  }

  let object: Buffer;
  try {
    object = await pkcs11.C_UnwrapKeyAsync(
      session,
      { mechanism: binding.CKM_AES_KEY_WRAP },
      key.handle,
      bytes.subarray(1),
      payloadTemplate(context)
    );
  } catch (error) {
    throw refusal(context, pkcs11CallError('C_UnwrapKey', error));
  }
  let payload: Buffer;
  try {
    const [value] = call('C_GetAttributeValue', () =>
      pkcs11.C_GetAttributeValue(session, object, [{ type: binding.CKA_VALUE }])
    );
    if (value === undefined)
      throw new Pkcs11CallError('C_GetAttributeValue', undefined);
    payload = value.value;
  } catch (error) {
    destroy(context, object);
    throw error;
  }
  try {
    destroy(context, object);
  } catch (error) {
    payload.fill(0);
    throw error;
  }
  try {
    const expected = aadDigest(encodedAad);
    if (
      payload.length !== DATA_KEY_BYTES + DIGEST_BYTES ||
      !timingSafeEqual(payload.subarray(DATA_KEY_BYTES), expected)
    ) {
      throw new KeyDecryptionError({
        detail: 'the associated data does not match',
      });
    }
    return Buffer.from(payload.subarray(0, DATA_KEY_BYTES));
  } finally {
    payload.fill(0);
  }
}
