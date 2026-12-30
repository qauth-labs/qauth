/**
 * What the post-quantum vector scripts share (#1200): the throwaway seeds and
 * the append-only write of a `qauth-vectors/1-rc.0` or, since #1247,
 * `qauth-vectors/1-rc.1` file. Nothing imports this
 * module but the scripts beside it.
 */
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

/** One case of a vector file. */
export interface VectorCase<I = unknown, E = unknown> {
  id: string;
  input: I;
  expected: E;
  notes: string;
}

/** A 32-byte seed: SHA-256 of a label that says it is a throwaway test key. */
export const throwawaySeed = (label: string): Buffer =>
  createHash('sha256').update(`qauth test-vectors throwaway ${label}`).digest();

const BASE64URL_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/**
 * The same bytes in non-canonical unpadded base64url: the lowest unused bit of
 * the last character set, which a lenient decoder ignores. Throws for an
 * encoding with no unused bits (a byte count divisible by three).
 */
export function nonCanonicalBase64url(encoded: string): string {
  const last = BASE64URL_ALPHABET.indexOf(encoded.at(-1) ?? '');
  if (encoded.length % 4 === 0 || last < 0 || (last & 1) !== 0) {
    throw new Error('no unused bit to set in this base64url');
  }
  const alias = encoded.slice(0, -1) + BASE64URL_ALPHABET[last | 1];
  if (
    !Buffer.from(alias, 'base64url').equals(Buffer.from(encoded, 'base64url'))
  ) {
    throw new Error(
      'the non-canonical encoding does not decode to the same bytes'
    );
  }
  return alias;
}

/** The repository root, from this script's directory. */
export const repositoryRoot = (): string =>
  resolve(__dirname, '..', '..', '..', '..', '..');

/** The cases already committed in `test-vectors/<id>.json`, or none. */
export function committedCases<C extends VectorCase>(id: string): C[] {
  const path = join(repositoryRoot(), 'test-vectors', `${id}.json`);
  return existsSync(path)
    ? (JSON.parse(readFileSync(path, 'utf8')) as { cases: C[] }).cases
    : [];
}

/**
 * Write `test-vectors/<id>.json`: every case already committed, by id, then the
 * cases of `generated` the file lacks. Vectors are append-only
 * (test-vectors/README.md), and a signature made again is never the same, so a
 * committed case is never rewritten; to change one, give it a new id and
 * delete the old one by hand.
 *
 * `options.schema` is the format the file names: `qauth-vectors/1-rc.0`
 * unless its cases need a reader that knows more (#1247).
 */
export function writeVectorFile(
  id: string,
  file: { description: string; source: string },
  generated: readonly VectorCase[],
  options: {
    readonly schema?: 'qauth-vectors/1-rc.0' | 'qauth-vectors/1-rc.1';
  } = {}
): void {
  const schema = options.schema ?? 'qauth-vectors/1-rc.0';
  const root = repositoryRoot();
  const path = join(root, 'test-vectors', `${id}.json`);
  const committed = committedCases(id);
  const kept = new Set(committed.map((c) => c.id));
  const added = generated.filter((c) => !kept.has(c.id));
  const cases = [...committed, ...added];
  const ids = cases.map((c) => c.id);
  const duplicate = ids.find((caseId, index) => ids.indexOf(caseId) !== index);
  if (duplicate !== undefined)
    throw new Error(`${id}: case id ${duplicate} twice`);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(
    path,
    `${JSON.stringify({ schema, id, ...file, cases }, null, 2)}\n`
  );
  execFileSync('pnpm', ['exec', 'oxfmt', path], {
    cwd: root,
    stdio: 'inherit',
  });
  console.log(
    `core-crypto: wrote test-vectors/${id}.json (${cases.length} cases, ${added.length} new, ${committed.length} kept)`
  );
}
