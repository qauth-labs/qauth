/**
 * What a replay says of a flow, from its replay.json (#568).
 *
 * delurio ends a replay with one code for two things: a step the server answered otherwise, and an
 * exit no walk of the binding goes to. A binding says of some exits why a replay cannot reach them
 * (`skip`), such as a check that finds the cache down. The first is what `graphs:replay -- --bound`
 * fails on. The second is a gap in what the replays reach, which `graphs-coverage` fails on, by name
 * (ADR-021 §3), so it is told apart here and not hidden.
 */
import { readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

/**
 * @param {unknown} report a replay.json, read
 * @returns {{ matched: number, notBound: number, failed: string[] } | undefined} the walks by how
 *   they ended, or undefined for what is no report
 */
export function walksOf(report) {
  const walks = report?.walks;
  if (!Array.isArray(walks) || walks.length === 0) return undefined;
  const of = (status) => walks.filter((walk) => walk?.status === status);
  return {
    matched: of('pass').length,
    notBound: of('not bound').length,
    // Every other word, one a later version adds among them, is a walk that did not match.
    failed: walks
      .filter((walk) => walk?.status !== 'pass' && walk?.status !== 'not bound')
      .map((walk) => String(walk?.title ?? walk?.id)),
  };
}

/** Whether a run that started then wrote the last file of a flow's report. */
export function isReported(folder, since) {
  const at = statSync(join(folder, 'coverage.json'), { throwIfNoEntry: false })?.mtimeMs;
  return at !== undefined && at >= since;
}

/**
 * Whether every walk a flow's binding could make matched, of the report a run wrote.
 *
 * @param {string} folder the flow's folder under the replay's `--out`
 * @param {number} since when the run started, in ms: an older report is of another run
 * @returns {{ ok: boolean, says: string }}
 */
export function outcomeOf(folder, since) {
  const file = join(folder, 'replay.json');
  let walks;
  try {
    if (statSync(file).mtimeMs < since) return { ok: false, says: 'this run wrote no report' };
    walks = walksOf(JSON.parse(readFileSync(file, 'utf8')));
  } catch (error) {
    return { ok: false, says: `its report could not be read: ${error.message}` };
  }
  if (walks === undefined) return { ok: false, says: 'its report has no walk' };
  const { matched, notBound, failed } = walks;
  if (failed.length > 0) return { ok: false, says: `did not match: ${failed.join('; ')}` };
  if (matched === 0) return { ok: false, says: 'no walk was made' };
  const gap =
    notBound === 0 ? '' : `; ends without a walk, for graphs-coverage to report: ${notBound}`;
  return { ok: true, says: `every walk made matched (${matched})${gap}` };
}
