import { generateKeyPairSync, type KeyObject } from 'node:crypto';

/** What {@link recordPrivateKeyExports} hands back. */
export interface PrivateKeyExports {
  /** Every DER buffer a private `KeyObject` exported while recording, the buffers themselves. */
  readonly buffers: readonly Buffer[];
  /** Put the original `export` back. */
  restore(): void;
}

type ExportMethod = (this: KeyObject, options?: unknown) => unknown;

/**
 * Record every DER buffer a private `KeyObject`'s `export` hands out until
 * `restore()`, so a test can check that the buffer that held a private key's
 * bytes reads as zeros once the code under test is done with it (#1112). A
 * copy of the export, zeroed in its place, leaves these buffers as they were.
 */
export function recordPrivateKeyExports(): PrivateKeyExports {
  // Every private key object shares one prototype, which defines `export`.
  const prototype = Object.getPrototypeOf(
    generateKeyPairSync('ed25519').privateKey
  ) as {
    export: ExportMethod;
  };
  const original = prototype.export;
  const buffers: Buffer[] = [];
  prototype.export = function (this: KeyObject, options?: unknown): unknown {
    const result = original.call(this, options);
    if (Buffer.isBuffer(result)) buffers.push(result);
    return result;
  };
  return {
    buffers,
    restore: () => {
      prototype.export = original;
    },
  };
}

/** Whether `bytes` holds at least one byte and every one of them is zero. */
export function isZeroed(bytes: Uint8Array): boolean {
  return bytes.length > 0 && bytes.every((byte) => byte === 0);
}
