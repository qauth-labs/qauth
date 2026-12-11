// The PKCS#11 KEK adapter (ADR-019 Decision 9, #579).
//
// An optional package: the auth server does not depend on it.
// `KEK_PROVIDER=pkcs11` makes the key library's `loadKekProvider` import
// `@qauth-labs/keys-pkcs11` and call `createKekProvider`; any other value never
// loads it, nor the native binding it needs. The KEK stays in an HSM, which
// wraps and unwraps data keys; signing stays in the signer.
export { createKekProvider } from './lib/pkcs11-kek-provider';
export { PKCS11_KEK_PROVIDER } from './lib/settings';
