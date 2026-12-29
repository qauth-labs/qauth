#!/usr/bin/env node
/**
 * delurio's kit check over QAuth's UI graphs (#561), run by `nx run graphs:kit-check`.
 *
 * Every `ui.yaml` under graphs/ is drawn with the kit it names, graphs/kits/libs-ui, and opened in
 * Chromium; each node must expose the role, the accessible name and the disabled state the graph
 * expects. The drawing and the expectations are delurio's (`renderCheckScreens` of the pinned
 * `@delurio/cli`). Its published command line has no `kit check` yet, so this script is the part
 * that is missing: it opens the page and compares (`lib.mjs`). It goes once delurio publishes the
 * command (ADR-021 §6: the graph tooling is delurio's).
 *
 *   node scripts/graph-kit/check.mjs [<graph folder>...]
 *
 * With no folder, every UI graph. Exit 0 clean, 2 a finding, 1 the check could not run. The browser
 * is the one apps/ui-checks pins (`pnpm --dir apps/ui-checks exec playwright install
 * chromium-headless-shell`).
 */
import { readdirSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { load } from '@delurio/cli/graph';
import { kitCss, resolveKit } from '@delurio/cli/kit';
import { nodeTexts, renderCheckScreens } from '@delurio/cli/wireframe';

import { errorLines, mismatches } from './lib.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const KIT = join(ROOT, 'graphs/kits/libs-ui/kit.yaml');
/** Graphs opened side by side: each is one page of one browser. */
const PAGES = 4;

/** Every folder under graphs/ that holds a ui.yaml, sorted. */
function uiGraphs() {
  return readdirSync(join(ROOT, 'graphs'), {
    recursive: true,
    withFileTypes: true,
  })
    .filter((entry) => entry.isFile() && entry.name === 'ui.yaml')
    .map((entry) => entry.parentPath)
    .sort();
}

/** Opens one graph's screens and returns what differs, and how many nodes were held. */
async function checkGraph(browser, folder) {
  const graph = load(folder);
  const findings = [];
  const kit = resolveKit(folder, graph.ui.kit, undefined);
  if (kit === null || resolve(kit.file) !== KIT) {
    // Drawn with delurio's plain components, it would pass and say nothing about libs/ui.
    findings.push({
      rule: 'kit-missing',
      message: 'the graph does not name graphs/kits/libs-ui',
    });
    return { held: 0, findings };
  }
  const { html, expected } = renderCheckScreens(graph, kit, (message) =>
    findings.push({ rule: 'kit-uncovered', message })
  );
  const page = await browser.newPage();
  try {
    await page.setContent(
      `<!doctype html><html lang="en"><head><title>${graph.flow.id}</title><style>${kitCss(kit, 'page')}</style></head><body>${html}</body></html>`
    );
    const session = await page.context().newCDPSession(page);
    await session.send('DOM.enable');
    const { nodes: domNodes } = await session.send('DOM.getFlattenedDocument', {
      depth: -1,
    });
    const { nodes: axNodes } = await session.send(
      'Accessibility.getFullAXTree'
    );
    // What it warns of, such as a missing sample, `graphs:check` reports.
    const textsOf = (id) => nodeTexts(graph, id, () => undefined);
    findings.push(
      ...mismatches({
        expected,
        nodes: graph.ui.nodes,
        textsOf,
        domNodes,
        axNodes,
      })
    );
  } finally {
    await page.close();
  }
  return { held: expected.length, findings };
}

async function main() {
  const named = process.argv.slice(2).map((folder) => resolve(folder));
  const folders = named.length > 0 ? named : uiGraphs();
  if (folders.length === 0) throw new Error('no ui.yaml under graphs/');
  // Playwright is apps/ui-checks' dependency, not the root's.
  const { chromium } = createRequire(join(ROOT, 'apps/ui-checks/package.json'))(
    '@playwright/test'
  );
  const browser = await chromium.launch();
  const results = new Array(folders.length);
  try {
    let next = 0;
    const worker = async () => {
      while (next < folders.length) {
        const at = next++;
        results[at] = await checkGraph(browser, folders[at]);
      }
    };
    await Promise.all(Array.from({ length: PAGES }, worker));
  } finally {
    await browser.close();
  }
  let errors = 0;
  let held = 0;
  folders.forEach((folder, at) => {
    const file = join(folder, 'ui.yaml');
    held += results[at].held;
    const lines = errorLines(
      relative(process.cwd(), file),
      readFileSync(file, 'utf8'),
      results[at].findings
    );
    errors += lines.length;
    for (const line of lines) console.log(line);
  });
  console.log(
    `graphs:kit-check: ${folders.length} graphs, ${held} nodes held, ${errors} errors`
  );
  process.exitCode = errors > 0 ? 2 : 0;
}

main().catch((error) => {
  console.error(
    `graphs:kit-check: ${error instanceof Error ? error.message : error}`
  );
  process.exitCode = 1;
});
