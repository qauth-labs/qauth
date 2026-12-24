# @qauth-labs/keys-pkcs11

An optional KEK provider that keeps QAuth's key-encryption key (KEK) in a hardware security module
(HSM), through PKCS#11
([ADR-019 Decision 9](../../../docs/adr/019-deployment-topology-and-trust-boundaries.md), #579).

QAuth stores every realm key envelope-encrypted: a random data key encrypts the key material, and
the KEK wraps the data key ([`@qauth-labs/server-keys`](../../server/keys/README.md)). With this
provider the KEK is an AES-256 key the HSM holds and never lets out: QAuth hands a data key to the
HSM to wrap it and the wrapped bytes back to unwrap it. Signing stays in QAuth's signer; the HSM
only wraps data keys.

The HSM vendor's PKCS#11 library is native code, loaded into the signer's process. That is why
this is a package of its own: the auth server does not depend on it, `KEK_PROVIDER=pkcs11` makes
the signer import it at boot, and any other value never loads it, its binding or the vendor's
library. Only the signer role loads the library and holds the PIN. See [Installing](#installing).

## Settings

| Variable               | Meaning                                                                                                                                     |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| `KEK_PROVIDER`         | `pkcs11` selects this provider.                                                                                                             |
| `KEK_PKCS11_MODULE`    | Required. The absolute path of the vendor's PKCS#11 library, for example `/usr/lib/softhsm/libsofthsm2.so`.                                 |
| `KEK_PKCS11_SLOT`      | Required. The ID of the slot that holds the token, in decimal or as `0x` hex, as `pkcs11-tool --list-slots` prints it.                      |
| `KEK_PKCS11_KEY_LABEL` | Required. The `CKA_LABEL` of the KEK, for example `qauth-kek`. At most 64 characters.                                                       |
| `KEK_PKCS11_PIN_PATH`  | Required. The absolute path of a file holding the token's user PIN, on one line.                                                            |
| `KEK_PKCS11_MECHANISM` | Optional. `aes-gcm` (the default) or `aes-key-wrap`, for an HSM that does not take AES-GCM as QAuth uses it. See [Mechanisms](#mechanisms). |

The boot stops, naming the variable, when:

- A required variable is missing, the library or PIN path is not absolute, the library is not a
  regular file, the slot is not a number, or the label is too long or holds a control character.
- The PIN file is missing, unreadable, not a regular file, empty, larger than 4 KiB, or holds a
  control character inside the PIN or bytes that are not UTF-8.
- Any other `KEK_PKCS11_*` variable is set. The PIN is never read from a variable, where it would
  show in the process environment: `KEK_PKCS11_PIN` is refused with a pointer to
  `KEK_PKCS11_PIN_PATH`. The error names the variable, never its value.
- The pkcs11js binding is not built for this Node (see [Installing](#installing)).

The boot warns when group or others can read the PIN file (restrict it with `chmod 600`) or can
write the library, which runs inside the signer. `KEK`, `KEK_PATH`, `KEK_PREVIOUS` and
`KEK_PREVIOUS_PATH` belong to the default provider; this one warns when they are set and ignores
them.

Creating the provider neither loads the library nor talks to the HSM, so an HSM outage does not
stop the boot. The first wrap or unwrap loads the library, opens a session and logs in.

## The key

The KEK is a secret key on the token with the label `KEK_PKCS11_KEY_LABEL`. It must be:

- an AES key (`CKK_AES`) of 256 bits (`CKA_VALUE_LEN` 32), a token object (`CKA_TOKEN` true);
- a private object (`CKA_PRIVATE` true), usable only after a login;
- unable to leave the HSM: `CKA_SENSITIVE` true and `CKA_EXTRACTABLE` false;
- allowed to `CKA_ENCRYPT` and `CKA_DECRYPT` for `aes-gcm`, or to `CKA_WRAP` and `CKA_UNWRAP` for
  `aes-key-wrap`;
- given a `CKA_ID`, 1 to 64 bytes: the key's version.

Each version of the KEK is its own key on the token, with the same label and a `CKA_ID` of its
own. The provider wraps under the version with the highest `CKA_ID`, read as a number, and unwraps
a row under the version the row names. `kekRef` is the label and that version in hex,
`pkcs11:<label>#<CKA_ID>`, for example `pkcs11:qauth-kek#01`. The token's serial and the slot are
not part of it, so a cluster member or a token restored from a backup keeps opening the rows.

A version that is not AES-256, not a token object, not private, whose attributes the token does
not give, or whose `CKA_ID` another key of the label shares, is refused; while it is the newest,
every wrap fails with `KEK_ACCESS_DENIED`. A version that can leave the HSM wraps nothing either;
rows already wrapped under it still unwrap, with a warning, so the KEK rotation can move them to a
version that cannot.

A key whose value has been outside the HSM (`CKA_ALWAYS_SENSITIVE` or `CKA_NEVER_EXTRACTABLE`
false: it was imported, or was once extractable or not sensitive) is used, with a warning: any
copy of that value opens every key it wraps, so it must be kept as safe as the HSM. Generate the
key in the HSM instead. When the version that wraps changes, the provider warns too: a version
no operator added means someone else can create keys on the token.

### Rotating the KEK

Create a key with the same label and a higher `CKA_ID`. The provider scans the token's keys when
it opens a session and every 5 minutes, so new wraps use the new version within 5 minutes,
without a restart. A row that names a version the provider has not seen yet makes it scan again,
at most once every 10 seconds: such a row, wrapped by another signer just after the version was
created, can fail with `KEK_UNKNOWN_REF` for those seconds, and opens on the next try.
Rows wrapped under the old version keep opening; `auth-server:keys:rewrap` re-wraps them to the
new one (the KEK rotation, #545). Start it at least 5 minutes after creating the new version, or
after restarting every signer, so that no signer still wraps under the old one. Delete the old key
only once the command reports that every stored key is on the new version and opens; if a signer
wrapped a key under the old version in the meantime, run it again first.

## Mechanisms

| Setting             | Mechanism                             | PKCS#11 calls                                                                          | Wrapped bytes |
| ------------------- | ------------------------------------- | -------------------------------------------------------------------------------------- | ------------- |
| `aes-gcm` (default) | `CKM_AES_GCM`, 96-bit IV, 128-bit tag | `C_EncryptInit`, `C_Encrypt`, `C_DecryptInit`, `C_Decrypt`                             | 61            |
| `aes-key-wrap`      | `CKM_AES_KEY_WRAP` (RFC 3394)         | `C_CreateObject`, `C_WrapKey`, `C_UnwrapKey`, `C_GetAttributeValue`, `C_DestroyObject` | 73            |

Both are bound to the key's associated data: its realm, purpose, scope, `kid`, algorithm and
format version (`encodeKeyAad` of `@qauth-labs/server-keys`). Wrapped bytes moved to another row,
or read with other associated data, do not open: `KEY_DECRYPTION_FAILED`. The first byte of the
wrapped bytes names the format, so the provider unwraps both formats whichever it wraps with:
switching the setting needs no re-wrap.

**AES-GCM**, the default, stores `0x01 || IV || ciphertext || tag`. The signer draws a random
12-byte IV for each wrap, and the HSM authenticates the associated data as GCM's additional data.

**AES key wrap** is the fallback for an HSM without AES-GCM. Key wrap takes no associated data,
so the provider binds it itself: it wraps the data key together with the SHA-256 of the
associated data, `0x02 || KW(data key || SHA-256(0x02 || associated data))`, and after an unwrap
compares the digest with the one of the associated data it was given. Key wrap checks the
integrity of all 64 bytes, so the digest cannot be changed or moved to another data key. The
difference from AES-GCM:

- The HSM checks the wrapped bytes, but the associated data is compared by the signer after the
  unwrap, not inside the HSM.
- Key wrap wraps key objects, not data: for a moment the data key and the digest are a session
  object in the HSM, created to be wrapped or by the unwrap, extractable and not sensitive, and
  destroyed straight after. The token must let a session create such an object and read its
  value.
- Key wrap is deterministic: the same data key and associated data give the same bytes. Each
  data key is random and wrapped once, so nothing repeats in practice.
- The KEK needs `CKA_WRAP` and `CKA_UNWRAP`, so it can wrap any extractable key on the token, not
  only the signer's session objects, and unwrap bytes into new keys. Keep the KEK on a token or
  partition of its own, with no other extractable keys, or limit what it wraps and unwraps with
  `CKA_WRAP_TEMPLATE` and `CKA_UNWRAP_TEMPLATE` where the HSM supports them.

**An HSM that draws the IV itself.** Some HSMs in FIPS mode do not take an IV from the caller for
AES-GCM: they draw it and return it in a place of their own. For example, Luna 7 with HSM policy 12
(non-FIPS algorithms) off appends it to the ciphertext
([Thales, CKM_AES_GCM](https://thalesdocs.com/gphsm/luna/7/docs/network/Content/sdk/mechanisms/CKM_AES_GCM.htm)),
and nShield draws one when given an IV of zero length and prepends it
([Entrust, mechanisms](https://nshielddocs.entrust.com/security-world-docs/api-pkcs11/mechanisms.html)).
This provider does not support that yet: on such an HSM, `aes-gcm` fails with
`KEK_ACCESS_DENIED`, the health reason naming `C_EncryptInit` and the return value (usually
`CKR_MECHANISM_PARAM_INVALID`). Use `aes-key-wrap` if the HSM allows the session objects above.

## The PIN

The provider reads the PIN from `KEK_PKCS11_PIN_PATH` at boot, to check the file, and again at
every login, so an orchestrator that rewrites the file hands the signer the new PIN without a
restart. It logs in as the normal user (`CKU_USER`). The PIN is never logged and never part of an
error, a detail or a health reason; the buffer it is read into is zeroed after the login. The
binding takes the PIN as a JavaScript string, which stays in the signer's heap until it is
collected, and copies it once more in native memory that it does not zero.

When the token refuses the PIN (`CKR_PIN_INCORRECT`, `CKR_PIN_INVALID`, `CKR_PIN_LEN_RANGE`,
`CKR_PIN_EXPIRED` or `CKR_PIN_LOCKED`), no provider of the process logs in again with the same
library, slot and PIN file until the file changes (its size, inode or modification time): each
try counts against the token's limit of wrong PINs, and a locked PIN needs the security officer.
Every call fails with `KEK_ACCESS_DENIED` meanwhile, the reason naming the refusal; rewriting the
file with the right PIN is enough, no restart.

A login belongs to the process, not to the session: when another session of the same process is
logged in to the token, the token accepts the login without checking the PIN again.

## Sessions

Each provider, one per signer worker, keeps one read-only session and runs its calls on it one at a
time, since a session runs one operation at a time. The library is loaded and initialized
(`C_Initialize` with `CKF_OS_LOCKING_OK`) once per process, shared by the providers that name it,
and finalized when the last one closes; closing a provider waits for its calls already made.

Only the operations themselves (`C_Encrypt`, `C_Decrypt`, `C_WrapKey`, `C_UnwrapKey`) run on
Node's thread pool. The binding has no other asynchronous calls, so opening a session, logging
in, finding the keys and starting an operation (`C_EncryptInit`, `C_DecryptInit`) run on the
event loop: with a network HSM, each wrap and unwrap holds the signer's event loop for a round
trip, and a call to an HSM that does not answer holds it for the vendor library's timeout. Set
that timeout short in the vendor's client configuration.

When a call finds its session gone (`CKR_SESSION_HANDLE_INVALID`, `CKR_SESSION_CLOSED`, a logged-out
user, handles that no longer exist, `CKR_DEVICE_REMOVED`, `CKR_DEVICE_ERROR`,
`CKR_TOKEN_NOT_PRESENT`, or a library that was finalized, `CKR_CRYPTOKI_NOT_INITIALIZED`), the
provider opens a new session, logs in, finds the keys again and makes the call once more. A
network HSM that restarted, failed over or timed out an idle session is thus reopened by the next
call. If the second attempt fails too, the call fails as below.

When opening a session fails, the calls of the next second fail at once with the same error,
without calling the library; while it keeps failing, that wait doubles, up to 30 seconds. An HSM
that does not answer then holds the event loop once per wait, not at every call. A session left
with an operation it never finished (`CKR_OPERATION_ACTIVE`) is replaced the same way.

## When the HSM is unavailable

The error the signer gets says who has to act:

- `KEK_UNAVAILABLE`: the HSM, its connection or its memory failed, the token is not present, or
  the library is busy. The same call may succeed later.
- `KEK_ACCESS_DENIED`: an operator has to act. A wrong, expired or locked PIN, a slot that does
  not exist, a library that does not load or cannot lock across threads (`CKR_CANT_LOCK`), a key
  that is missing, not AES-256, able to leave the
  HSM or not allowed the operation, or a mechanism or parameter the token does not take.
- `KEY_DECRYPTION_FAILED`: the HSM refused the wrapped bytes while the session still answers: a
  row that does not belong to that key and associated data. Never retried.
- `KEK_UNKNOWN_REF`: the row names another label, or a version the token does not hold.

Each error's `cause` names the PKCS#11 function and its return value, for the signer's log, and
`health()` reports the same, for example
`KEK_ACCESS_DENIED: C_Login returned CKR_PIN_INCORRECT`. During an outage, keys the signer already
unwrapped keep working from its memory; loading a key that is not in memory, creating a key and a
rotation fail until the HSM answers again (see the key library's README).

## SoftHSM, for tests

[SoftHSM](https://github.com/softhsm/SoftHSMv2) is a software token behind the same interface.
It keeps keys in files, not in hardware: use it to test, never to protect a production KEK.
The steps below use `softhsm2-util` and OpenSC's `pkcs11-tool`; on Debian or Ubuntu,
`apt-get install softhsm2 opensc`.

```console
# A token directory of its own
mkdir -p /srv/qauth-hsm/tokens
cat > /srv/qauth-hsm/softhsm2.conf <<'CONF'
directories.tokendir = /srv/qauth-hsm/tokens
objectstore.backend = file
log.level = ERROR
CONF
export SOFTHSM2_CONF=/srv/qauth-hsm/softhsm2.conf
MODULE=/usr/lib/softhsm/libsofthsm2.so

# A token, with its security officer PIN and user PIN
softhsm2-util --init-token --free --label qauth --so-pin <so-pin> --pin <user-pin>
softhsm2-util --show-slots            # the token's slot ID: KEK_PKCS11_SLOT

# The KEK: AES-256, sensitive, not extractable, version 01
pkcs11-tool --module "$MODULE" --token-label qauth --login --pin <user-pin> \
  --keygen --key-type AES:32 --label qauth-kek --id 01 --sensitive
pkcs11-tool --module "$MODULE" --token-label qauth --login --pin <user-pin> --list-objects --type secrkey
# Access: sensitive, always sensitive, never extractable, local

# The PIN file and the settings
printf '%s\n' '<user-pin>' > /srv/qauth-hsm/pin && chmod 600 /srv/qauth-hsm/pin
```

```dotenv
KEK_PROVIDER=pkcs11
KEK_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so
KEK_PKCS11_SLOT=<the slot ID>
KEK_PKCS11_KEY_LABEL=qauth-kek
KEK_PKCS11_PIN_PATH=/srv/qauth-hsm/pin
```

The signer's process needs `SOFTHSM2_CONF` too. SoftHSM gives a new token its lasting slot ID
when the library is next initialized, so read the slot with `--show-slots` after `--init-token`,
as above. A second version is `--id 02`.

## A real HSM

The steps are the same with the vendor's tools. As an example, a Luna 7 network HSM: install the
Luna client, register the client with the HSM partition, and use the client's PKCS#11 library as
`KEK_PKCS11_MODULE` and the partition's slot as `KEK_PKCS11_SLOT`. Then:

1. Check the mechanisms with `pkcs11-tool --module <library> --slot <slot> --list-mechanisms`:
   `AES-GCM` with `encrypt, decrypt` for `aes-gcm`, or `AES-KEY-WRAP` with `wrap, unwrap` for
   `aes-key-wrap`.
2. Create the key on the partition with the vendor's tool or `pkcs11-tool` as above: AES-256,
   the label, `CKA_ID` 01, sensitive, not extractable. Check its attributes with
   `--list-objects`.
3. Create a crypto officer or user for the signer, write its PIN or partition password to the PIN
   file, readable only by the signer's user.
4. Start the signer and read its log. The signer's key custody check calls the provider's
   `health()`, which wraps a probe under the key; a failure carries the reason, such as
   `KEK_ACCESS_DENIED: C_EncryptInit returned CKR_MECHANISM_PARAM_INVALID`.

On Luna 7, AES-GCM takes the caller's IV only with HSM policy 12 (non-FIPS algorithms) on; with
it off, see [An HSM that draws the IV itself](#mechanisms). Check the same for your HSM in its
vendor's documentation.

Vendor libraries are usually built for glibc, while the auth-server image is Alpine (musl). A
glibc library does not load in a musl process, and the auth server's native modules and this
binding, compiled on Alpine, do not load on glibc. For such a library, build the signer's image
with both stages on a glibc base, such as `node:26-bookworm-slim`, in place of `node:26-alpine`,
with `apt-get` in place of `apk` for the build tools (the auth-server Dockerfile installs
`build-base cmake linux-headers rustup`, and this package also needs `python3`) and for the
runner's user. Everything native is then compiled for glibc, where the vendor's library loads.

## Installing

The auth-server image does not contain this package. Add it where the auth server resolves
packages: `node_modules/@qauth-labs/keys-pkcs11` beside the server, with its binding
compiled. Node strips no types there, so the sources cannot run: `keys-pkcs11:bundle` compiles the
package into one folder, `dist/libs/keys/pkcs11`, and copies pkcs11js into it as it is, so compile
the binding first. pnpm does not compile pkcs11js at install (`allowBuilds` in `pnpm-workspace.yaml`), so
no install, image or job that does not use an HSM needs a C++ toolchain; build it where the
adapter is deployed, on the same libc as the runner. For example, in a copy of
`apps/auth-server/Dockerfile`, for an Alpine signer (SoftHSM, or a vendor library built for musl;
for a glibc one, see [A real HSM](#a-real-hsm)):

```dockerfile
# builder stage, after the auth server's own build
RUN apk add --no-cache python3 && node libs/keys/pkcs11/scripts/build-binding.mjs
RUN NX_DAEMON=false NX_NO_CLOUD=true \
    pnpm nx run keys-pkcs11:bundle --skip-nx-cache --exclude-task-dependencies

# runner stage, after `COPY --from=builder ... /app/dist/apps/auth-server/ ./`
COPY --from=builder --chown=nodejs:nodejs /app/dist/libs/keys/pkcs11/ ./node_modules/@qauth-labs/keys-pkcs11/
```

`scripts/build-binding.mjs` compiles the addon with the node-gyp inside Node's own npm, against
the headers of the Node that runs it, so nothing is downloaded. It needs Python 3, make and a C++
compiler (the auth-server builder stage has make and g++). In the repository,
`pnpm exec nx run keys-pkcs11:binding` does the same. The addon uses Node-API, so a later Node
major loads it without a rebuild. Add the vendor's library and its configuration to the runner
stage, and see [A real HSM](#a-real-hsm) about the base image.

Then set `KEK_PROVIDER=pkcs11` and the settings above. Without the package, `KEK_PROVIDER=pkcs11`
stops the boot with "KEK_PROVIDER names a KEK provider whose package is not installed"; with the
package but not the binding, with a message that says how to build it.

### The binding

[pkcs11js](https://github.com/PeculiarVentures/pkcs11js) (MIT, Peculiar Ventures, no
dependencies) is a Node-API addon over the PKCS#11 C interface; Node has no PKCS#11 client of its
own, and its FFI module is experimental. It is pinned to an exact version in the workspace catalog:
it is native code in the process that holds the keys, so a bump is a reviewed change.

## Tests

- `pnpm exec nx run keys-pkcs11:test` runs the settings, PIN file, `kekRef` and error-mapping
  tests, and the SoftHSM suite: the KEK provider contract for both mechanisms, wrong associated
  data, both formats under either setting, key versions and rotation, refused keys, a dropped
  session and a finalized library reopened by the next call, concurrent calls on one session, and
  a wrong PIN that shows in no error, health reason or warning.
- The SoftHSM suite needs SoftHSM's library and the built binding
  (`pnpm exec nx run keys-pkcs11:binding`). It finds the library where distributions install it,
  or at `SOFTHSM2_MODULE`, and makes its own tokens in a temporary directory. Without either it
  skips locally and fails on CI, whose unit job installs `softhsm2` and builds the binding.
