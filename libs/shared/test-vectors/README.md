# @qauth-labs/shared-test-vectors

The TypeScript side of the shared test vectors (#478, #597, ADR-018 §6 and §7): the
`qauth-vectors/1-rc.0` format, its validator and key scan, `loadVectors` for tests, and the runner
that runs the vectors in every SDK of this repository. The vector files themselves, and how another
language reads them, are in [`test-vectors/`](../../../test-vectors/README.md) at the repository
root.

## What it holds

| Module                        | What                                                                                        |
| ----------------------------- | ------------------------------------------------------------------------------------------- |
| `lib/format.ts`               | The format as a Zod schema, with the two rules JSON Schema cannot state                     |
| `lib/json-schema.ts`          | The published JSON Schema, generated from the Zod schema                                    |
| `lib/validate.ts`             | `validateVectorFile`, `parseVectorFile`, and the tree walk behind `test-vectors:validate`   |
| `lib/load.ts`                 | `loadVectors(id)`: read, validate and type one file                                         |
| `lib/keys.ts`                 | The key scan: no key that is not a throwaway test key or a published example                |
| `lib/run.ts`                  | The runner: a vector file through an adapter function, each failing case with its diff      |
| `lib/claims.ts`               | An SDK's `vectors/claims.json` (`qauth-vector-claims/1-rc.0`) and the checks on its adapter |
| `lib/sdks.ts`                 | Finding the SDKs under `libs/sdk/` and checking one, as the SDK vector job does             |
| `lib/sdk-vectors.test.ts`     | The SDK vector job: every SDK runs every family it claims                                   |
| `scripts/validate-vectors.ts` | The `test-vectors:validate` target's command: the validator and the key scan                |
| `scripts/export-schema.ts`    | The `schema-export` target's command: writes both JSON Schemas under `test-vectors/schema/` |

```ts
import { loadVectors } from '@qauth-labs/shared-test-vectors';

const vectors = loadVectors<
  { code_verifier: string; code_challenge: string },
  { computed_challenge: string | null; accepted: boolean }
>('pkce/s256');

it.each(vectors.cases)('$id', ({ input, expected }) => {
  // Rebuild the whole expected object from the code under test, so a wrong
  // value anywhere in a case fails it.
  expect(check(input)).toEqual(expected);
});
```

`loadVectors` throws on a malformed id, a missing file, or a file the validator rejects, so a test
never runs against a file `test-vectors:validate` would fail.

The library is `scope:shared` and imports no workspace package. It depends on the `test-vectors`
project (`implicitDependencies`), so a change to a vector file invalidates the cached `test` result
of every project that depends on this library.

## The SDK vector job

Every project under `libs/sdk/` tagged `type:sdk` keeps a `vectors/claims.json` naming the vector
families it runs, and a `vectors/adapter.ts` exporting `adapters`: one function per claimed family,
from a case's `input` to the outcome the SDK computes. `lib/sdk-vectors.test.ts` runs each SDK's
claimed families through its adapter and fails on a missing claims file, a claimed family without
a function, a function for a family nobody claimed, and every failing case, named by family, case id
and the members that differ. An SDK's `test` target depends on the `sdk-vectors` target here, so
`nx test resource-guard` runs its vectors first; CI's repository-wide unit run runs the file on every
pull request.

SDK libraries import no workspace package, so this library imports each adapter by its path rather
than the SDK importing a runner. [`test-vectors/SDKS.md`](../../../test-vectors/SDKS.md) states the
same contract for any language.
