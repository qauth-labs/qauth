import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { REPO_ROOT } from './workspace';

/**
 * Every warning of the navigation graphs is one the guide gives a reason for (#1616).
 *
 * delurio warns, and does not fail, where two pages of an app share a title and where a link and the
 * page it opens are named differently (`nav-note`). It has no way to accept a difference that is
 * right, so `graphs/README.md` ("Links named differently from their page") lists those with their
 * reasons. Without this test a new one would pass CI unread, and a row could outlive its warning.
 */

const HEADING = '### Links named differently from their page\n';

/** What delurio says of `graphs/nav`: each `nav-note` warning by its code, each link it names, and how many it names. */
function navNotes() {
  const cli = join(
    dirname(createRequire(__filename).resolve('@delurio/cli/package.json')),
    'js/cli.js'
  );
  const run = spawnSync(
    process.execPath,
    [cli, 'check', 'graphs/nav', '--strict', '--no-app'],
    { cwd: REPO_ROOT, encoding: 'utf8' }
  );
  const output = `${run.stdout}${run.stderr}`;
  return {
    status: run.status,
    output,
    codes: [
      ...output.matchAll(/: warning: .* \(([a-z-]+)\) \[nav-note\]$/gm),
    ].map(([, code]) => code),
    links: [
      ...output.matchAll(
        /^graphs\/nav\/([\w-]+)\/\S+ note: “(.+?)” \(.+\) opens a page titled “(.+)”\.$/gm
      ),
    ].map(([, app, link, title]) => `${app}: “${link}” opens “${title}”`),
    notes: output.match(/^graphs\/nav\/\S+ note: “/gm)?.length ?? 0,
  };
}

/** The rows of the guide's table, in the same words, each with its reason. */
function accepted() {
  const guide = readFileSync(join(REPO_ROOT, 'graphs/README.md'), 'utf8');
  const [, after = ''] = guide.split(HEADING);
  const [section = ''] = after.split(/^#/m);
  return [
    ...section.matchAll(
      /^\| `([\w-]+)` +\| “(.+?)” +\| “(.+?)” +\| (.+?) +\|$/gm
    ),
  ].map(([, app, link, title, reason = '']) => ({
    link: `${app}: “${link}” opens “${title}”`,
    reason,
  }));
}

describe('the warnings of the navigation graphs', () => {
  const notes = navNotes();
  const rows = accepted();

  it('are read: the check ran on every app', () => {
    expect(notes.output).toMatch(/^delurio check: 2 graphs, 0 errors, /m);
    expect(notes.status).toBe(0);
  });

  it('are of links alone: no two pages of an app share a title', () => {
    expect(notes.codes.filter((code) => code !== 'words-differ')).toEqual([]);
    expect(notes.links).toHaveLength(notes.notes);
  });

  it('are each in the guide with a reason, and the guide has no other', () => {
    expect(rows.map(({ link }) => link).sort()).toEqual(notes.links.sort());
    expect(rows.filter(({ reason }) => reason.length < 20)).toEqual([]);
  });
});
