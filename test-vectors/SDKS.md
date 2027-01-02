# Running the shared vectors in an SDK

Every QAuth SDK runs the shared test vectors, in whatever language it is written
([ADR-018 §6](../docs/adr/018-1-0-scope-and-stability.md)). This guide says how: what an SDK
provides, what a runner does with it, how to add an SDK or a vector, and what CI holds each SDK to.
It assumes no TypeScript. The vector format itself is in [README.md](./README.md).

## The parts

| Part        | What it is                                                                                                                                                 |
| ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Vector file | `test-vectors/<area>/<name>.json`, a list of cases, each an `input` and the `expected` outcome. Its `description` says how to compute one from the other.  |
| Family      | One vector file, named by its id, such as `jwt/access-token`. An SDK runs a family whole, or not at all.                                                   |
| Claims file | `vectors/claims.json` in the SDK's directory: which families the SDK runs. Format `qauth-vector-claims/1-rc.0`, schema in `schema/sdk-claims.schema.json`. |
| Adapter     | Code in the SDK's repository, beside the claims file: one function per claimed family, which calls the SDK.                                                |
| Runner      | One per language: reads the claims, calls the adapter for every case, compares, and reports. TypeScript's is in `libs/shared/test-vectors`.                |

The vector files belong to no SDK. The claims file and the adapter belong to the SDK. The runner
belongs to the language.

## The adapter

An adapter has one function for each family the SDK claims, and no other. The function:

- takes one argument, a case's `input`, a JSON object;
- calls the SDK's public interface the way an application would, with the values `input` gives;
- returns a JSON object in the shape the family's `description` gives `expected`.

A refusal is an outcome, not a failure of the function. When the SDK refuses, the function returns
the stable error code the description names, such as `{"valid": false, "reason": "aud"}` or
`{"error": "unsupported_alg"}`. It translates the SDK's own exception or error type into that code.
The function throws, or raises, only when something is broken: a value it cannot read, or an outcome
it cannot classify. The runner reports that case as failed.

The adapter makes the SDK use what the case fixes:

- **The clock.** A case that names a time (`now`, in Unix seconds) is computed at that time. Set the
  SDK's clock, or the process clock, for the length of the call, and restore it.
- **Keys.** A case carries the public keys it needs, such as a JWKS. The adapter serves them to the
  SDK in place of a network fetch. No family needs the network.
- **Random values.** A case that fixes a value an SDK would pick at random, such as a `jti`, expects
  that value. The adapter passes it in, or replaces the SDK's random source for the call.

When the SDK has no way to take one of these, add one to the SDK. A vector the SDK cannot be pointed
at cannot be claimed.

## The claims file

```json
{
  "schema": "qauth-vector-claims/1-rc.0",
  "sdk": "@qauth-labs/resource-guard",
  "language": "typescript",
  "adapter": "adapter.ts",
  "families": ["jwt/access-token", "resource/bearer-challenge"],
  "notes": "Optional: why it claims what it claims, and what it will claim later."
}
```

| Member     | Meaning                                                                                   |
| ---------- | ----------------------------------------------------------------------------------------- |
| `schema`   | The format version. A runner refuses a version it does not know.                          |
| `sdk`      | The SDK's package name.                                                                   |
| `language` | Lower case, such as `typescript`, `python` or `go`. It picks the runner.                  |
| `adapter`  | Where the adapter is, relative to the claims file. Required when `families` is not empty. |
| `families` | The family ids the SDK runs, each once. Empty for an SDK that no family covers yet.       |
| `notes`    | Optional text.                                                                            |

No other member is allowed. A claim is a promise: the SDK has an adapter function for the family and
passes every case of it, today. A family the SDK will support later is not claimed until then; say
so in `notes`.

## What a runner does

Write a runner once per language. It needs a JSON parser, a deep equality check and a way to load
the adapter. For each SDK:

1. Read `vectors/claims.json`. Refuse it unless `schema` is `"qauth-vector-claims/1-rc.0"`, it has
   no other member than those above, no family appears twice, and `adapter` is present when
   `families` is not empty.
2. Load the adapter. Compare its function names with `families`. **Fail when a claimed family has no
   function**, and when a function's family is not claimed.
3. For each claimed family, read `test-vectors/<family>.json`. Fail when there is no such file.
   Refuse the file unless its `schema` is `"qauth-vectors/1-rc.0"` or `"qauth-vectors/1-rc.1"`
   (#1247), which has the same members.
4. For each case, in file order and one at a time: call the family's function with a fresh copy of
   `input`. Compare what it returns with `expected` as JSON values: objects member by member, in any
   member order; arrays element by element, in order; strings, numbers, booleans and `null` by
   value. A member missing on either side is a difference. A thrown error fails the case.
5. Report every failing case on its own line: the family, the case `id`, and for each difference
   the path from the root of `expected`, the expected value and the value returned, for example
   `jwt/access-token wrong-audience: reason: expected "aud", got "iss"`.
6. Fail when anything failed. Run every family first, so one run names every failure.

Cases are run one at a time because an adapter may set process-wide state, such as the clock, for
the length of one call.

Here is the core of steps 3 to 5 as a Python sketch:

```python
import copy, json

MISSING = object()  # a member that is not there, which is not the same as null (None)

def show(value):
    return "(no member)" if value is MISSING else json.dumps(value)

def same_value(expected, actual):
    if isinstance(expected, bool) or isinstance(actual, bool):  # true is not 1
        return type(expected) is type(actual) and expected == actual
    if isinstance(expected, (int, float)) and isinstance(actual, (int, float)):
        return expected == actual  # numbers by value: 1 equals 1.0
    return type(expected) is type(actual) and expected == actual

def differences(expected, actual, path=""):
    if isinstance(expected, list) and isinstance(actual, list):
        if len(expected) != len(actual):
            return [(path, expected, actual)]
        return [d for i, (e, a) in enumerate(zip(expected, actual))
                for d in differences(e, a, f"{path}[{i}]")]
    if isinstance(expected, dict) and isinstance(actual, dict):
        keys = list(expected) + [k for k in actual if k not in expected]
        return [d for k in keys
                for d in differences(expected.get(k, MISSING), actual.get(k, MISSING),
                                     f"{path}.{k}" if path else k)]
    return [] if same_value(expected, actual) else [(path, expected, actual)]

def run_family(family, function, root):
    with open(f"{root}/test-vectors/{family}.json", encoding="utf-8") as f:
        vectors = json.load(f)
    if vectors["schema"] not in ("qauth-vectors/1-rc.0", "qauth-vectors/1-rc.1"):
        raise ValueError(f"unsupported vector format {vectors['schema']!r}")
    failures = []
    for case in vectors["cases"]:
        try:
            outcome = function(copy.deepcopy(case["input"]))
        except Exception as error:
            failures.append(f"{family} {case['id']}: {error}")
            continue
        for path, expected, got in differences(case["expected"], outcome):
            failures.append(f"{family} {case['id']}: {path or '(outcome)'}: "
                            f"expected {show(expected)}, got {show(got)}")
    return failures
```

`MISSING` keeps a member that is not there apart from one that is `null`. Numbers compare by value,
as JSON has one number type, but `true` never equals `1`, though Python says it does.

## Adding an SDK

In this repository:

1. Put the SDK in `libs/sdk/<name>/` and tag its Nx project `type:sdk`.
2. Add `vectors/claims.json`, even with an empty `families` list. CI fails an SDK without one.
3. Write the adapter in `vectors/`. For TypeScript it is a module that exports `adapters`, an object
   whose keys are family ids and whose values are the functions
   (`libs/sdk/resource-guard/vectors/adapter.ts` is one). The adapter is test code and never
   ships with the package.
4. Make the SDK's `test` target depend on `shared-test-vectors:sdk-vectors`, as
   `libs/sdk/resource-guard/project.json` does, so `nx test <name>` runs its vectors.
5. For a language this repository has no runner for, write the runner first (see above), give it a CI
   job, and add the language to `RUNNER_LANGUAGES` in `libs/shared/test-vectors/src/lib/sdks.ts`.
   Until then the TypeScript job fails the SDK, so it cannot claim families nobody runs.

In another repository, vendor this directory at a pinned commit, for example as a git subtree, keep
the claims file and the adapter in the SDK, and run the vectors with a runner written as above.
Validate the claims file with `schema/sdk-claims.schema.json`. Pinning a commit keeps the cases the
SDK was tested against; see the versioning rules below.

## Adding a vector

To add a case to a file, or a new file:

1. Write the case in the file's format. A new file has an `id` that matches its path and a
   `description` precise enough to implement in any language: what each member of `input` means,
   the shape of `expected`, every stable error code and when it applies. Where a check's order would
   change an outcome, make each case wrong in at most one way, or state the order.
2. Fix everything that would otherwise vary. Times are Unix seconds in `input`; random values are
   given in `input`; keys are generated for the file from a fixed seed or a fixed text.
3. Mark every key as a throwaway test key: a JWK's `kid` starts with `throwaway-test-`; a symmetric
   key or a secret decodes to text that says "throwaway test". Prefer public keys; a private key goes
   into a file only when the SDK signs with it (as in `client/private-key-jwt` and
   `client/dpop-proof`) or for a case about refusing one.
4. Run `pnpm exec nx run test-vectors:validate`. It checks the format and that case ids are unique,
   and its key scan reads every value, JSON held in a string, and the header and payload of every
   compact JWS in a string. It refuses a key that is not marked, private key members outside a
   marked key, and a private key as PEM or bare base64 DER. A key in an encoding it does not know,
   such as hex, gets past it, so review still reads every key.
5. Run the file somewhere: a server test that loads it with `loadVectors('<id>')`, or an SDK that
   claims it. A test fails while a vector file is run by nothing.

**Vectors are append-only.** A merged case is never edited and its id is never reused. A changed
expected result needs a new case id; the same change removes the old case, and its id stays retired.
An SDK pinned to an older commit keeps the old case and its old meaning. Until QAuth 1.0.0 the one
exception is a file generated from a release-candidate contract, such as `interaction/steps.json`,
which follows its source ([README.md](./README.md), "Versioning").

## What CI checks

| Check                                   | Where                                                  | Fails when                                                                                   |
| --------------------------------------- | ------------------------------------------------------ | -------------------------------------------------------------------------------------------- |
| Every vector file is valid              | `test-vectors:validate`, in the `coverage` job         | a file breaks the format, repeats a case id, or holds a key that is not a throwaway test key |
| Every SDK runs what it claims           | `libs/shared/test-vectors/src/lib/sdk-vectors.test.ts` | an SDK has no claims file, claims a family its adapter has no function for, or fails a case  |
| Every vector file runs somewhere        | `libs/shared/test-vectors/src/lib/vector-tree.test.ts` | no test loads a file and no SDK claims it                                                    |
| Each language's runner reports properly | `libs/shared/test-vectors/src/lib/run.test.ts`         | a failing case is not reported by its family, its id and the difference                      |

The unit-test rows run in CI's repository-wide unit run on every pull request.

## Who runs what

| Family                           | Run by                                                                                             |
| -------------------------------- | -------------------------------------------------------------------------------------------------- |
| `jwt/access-token`               | `resource-guard`; the server (`libs/server/jwt`)                                                   |
| `resource/bearer-challenge`      | `resource-guard`                                                                                   |
| `resource/metadata`              | `resource-guard`                                                                                   |
| `resource/scope-check`           | `resource-guard`                                                                                   |
| `resource/jwks-cache`            | `resource-guard`                                                                                   |
| `client/redirect-response`       | a reference reader; `node`                                                                         |
| `client/private-key-jwt`         | a reference reader; `node`; `admin` (#669)                                                         |
| `client/id-token`                | `node`                                                                                             |
| `client/token-exchange-request`  | a reference reader; `node`                                                                         |
| `client/logout-token`            | `node`                                                                                             |
| `client/dpop-proof`              | `admin` (#669)                                                                                     |
| `first-party/challenge-request`  | `node` (#717, experimental); the server's schemas (`libs/server/step-grammar`, `apps/auth-server`) |
| `first-party/challenge-response` | `node` (#717, experimental); the wire's JSON Schema (`libs/server/step-grammar`)                   |
| `first-party/end-user-ip`        | `node` (#717, experimental); the server's address check (`apps/auth-server`)                       |
| `pkce/s256`                      | the server (`libs/server/pkce`); `node`                                                            |
| `agent/act-chain`                | the server (`apps/auth-server`); `resource-guard` (#667)                                           |
| `agent/action-event`             | the schema of `libs/shared/events` (`apps/auth-server`)                                            |
| `dpop/proof`                     | the server (`libs/server/dpop`); `resource-guard` (#667)                                           |
| `pqc/parallel-hybrid-jws`        | the server (`libs/server/jwt`), a reference reader and `resource-guard`                            |
| `interaction/steps`              | the server (`libs/server/step-grammar`)                                                            |
| `interaction/proof-of-work`      | the server (`libs/server/sign-in-engine`) and `libs/shared/interaction-client`                     |
| `webhooks/signature`             | a reference reader                                                                                 |

A reference reader is a test in `libs/shared/test-vectors` written from the file's description with
`node:crypto` alone, which shows the file can be implemented as written until an SDK runs it. An
SDK's claims file is the record of what it runs; this table follows the claims files.
