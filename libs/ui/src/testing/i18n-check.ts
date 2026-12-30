/**
 * The checks of the message catalogs (#574), for tests: `@qauth-labs/ui/i18n/testing`.
 *
 * - {@link checkCatalog}: every message of a catalog is valid ICU MessageFormat with a
 *   description for translators, under a key of the agreed form.
 * - {@link compareCatalogs}: a translation has only keys of the English catalog, and each message
 *   takes the same arguments and tags as its English one.
 * - {@link extractMessageKeys}: the extraction. It reads the source of the given directories and
 *   finds every message key the code uses: the first argument of each `t(…)` and `rich(…)` call.
 *   A key that is not a literal cannot be checked, so it is reported too.
 *
 * Test code only: it reads files and parses TypeScript, which no page does.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';

import {
  isArgumentElement,
  isDateElement,
  isNumberElement,
  isPluralElement,
  isSelectElement,
  isTagElement,
  isTimeElement,
  type MessageFormatElement,
  parse,
} from '@formatjs/icu-messageformat-parser';
import * as ts from 'typescript/ast';
import { API } from 'typescript/sync';

/** A key: dot-separated kebab-case names, at least two (`ui.copy-field.copy`). */
export const MESSAGE_KEY_PATTERN =
  /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*(?:\.[a-z][a-z0-9]*(?:-[a-z0-9]+)*)+$/;

/** The functions whose first argument is a message key (`t('…')`, `translator.rich('…')`). */
const MESSAGE_FUNCTIONS = new Set(['t', 'rich']);

type CatalogLike = Readonly<Record<string, unknown>>;

/** What is wrong with a catalog, one line per problem; empty when nothing is. */
export function checkCatalog(catalog: CatalogLike): string[] {
  const problems: string[] = [];
  for (const [key, entry] of Object.entries(catalog)) {
    if (!MESSAGE_KEY_PATTERN.test(key)) {
      problems.push(
        `${key}: a key is dot-separated kebab-case names, such as ceremony.error.title`
      );
    }
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      problems.push(
        `${key}: an entry is { "message": "…", "description": "…" }`
      );
      continue;
    }
    const { message, description, ...rest } = entry as Record<string, unknown>;
    if (Object.keys(rest).length > 0) {
      problems.push(`${key}: unknown member ${Object.keys(rest).join(', ')}`);
    }
    if (typeof description !== 'string' || description.trim() === '') {
      problems.push(`${key}: needs a description for translators`);
    }
    if (typeof message !== 'string' || message.trim() === '') {
      problems.push(`${key}: needs a message`);
      continue;
    }
    try {
      parse(message, { requiresOtherClause: true });
    } catch (error) {
      problems.push(
        `${key}: not valid ICU MessageFormat: ${(error as Error).message}`
      );
    }
  }
  return problems;
}

/** What a message takes: each argument with its type, and each tag. */
function signature(
  elements: readonly MessageFormatElement[],
  into = new Set<string>()
): Set<string> {
  for (const element of elements) {
    if (isArgumentElement(element)) into.add(`{${element.value}}`);
    else if (isNumberElement(element)) into.add(`{${element.value}, number}`);
    else if (isDateElement(element)) into.add(`{${element.value}, date}`);
    else if (isTimeElement(element)) into.add(`{${element.value}, time}`);
    else if (isTagElement(element)) {
      into.add(`<${element.value}>`);
      signature(element.children, into);
    } else if (isPluralElement(element) || isSelectElement(element)) {
      into.add(
        `{${element.value}, ${isPluralElement(element) ? 'plural' : 'select'}}`
      );
      for (const option of Object.values(element.options))
        signature(option.value, into);
    }
  }
  return into;
}

function messageOf(entry: unknown): string | undefined {
  const message = (entry as { message?: unknown } | null)?.message;
  return typeof message === 'string' ? message : undefined;
}

/**
 * What is wrong with `translation` against the English catalog `source`: a key English does not
 * have, and a message whose arguments or tags differ from the English one's. A key the
 * translation leaves out is not a problem: the page shows the English message for it.
 */
export function compareCatalogs(
  source: CatalogLike,
  translation: CatalogLike
): string[] {
  const problems: string[] = [];
  for (const [key, entry] of Object.entries(translation)) {
    if (!Object.hasOwn(source, key)) {
      problems.push(`${key}: not a key of the English catalog`);
      continue;
    }
    const english = messageOf(source[key]);
    const translated = messageOf(entry);
    if (english === undefined || translated === undefined) continue;
    let theirs: Set<string>;
    try {
      theirs = signature(parse(translated));
    } catch {
      continue; // checkCatalog reports it.
    }
    const ours = signature(parse(english));
    const missing = [...ours].filter((part) => !theirs.has(part));
    const extra = [...theirs].filter((part) => !ours.has(part));
    if (missing.length > 0 || extra.length > 0) {
      problems.push(
        `${key}: takes ${[...theirs].join(' ') || 'nothing'}, the English takes ${[...ours].join(' ') || 'nothing'}`
      );
    }
  }
  return problems;
}

/** Where a key is used, or where a call passes something other than a literal key. */
export interface KeyUse {
  /** The key; for a non-literal argument, its source text. */
  readonly key: string;
  /** `path:line`, relative to the directory the extraction was given as `root`. */
  readonly at: string;
}

export interface Extraction {
  /** Every literal key, where it is used. */
  readonly keys: readonly KeyUse[];
  /** Each `t(…)` or `rich(…)` call whose key is not a literal. */
  readonly dynamic: readonly KeyUse[];
}

/** Whether a file is source a page runs: TypeScript, not a test, a declaration or generated. */
function isPageSource(name: string): boolean {
  return (
    /\.(?:ts|tsx|mts)$/.test(name) &&
    !/\.(?:test|spec)\.(?:ts|tsx|mts)$/.test(name) &&
    !name.endsWith('.d.ts') &&
    name !== 'routeTree.gen.ts'
  );
}

/** The page source under `directory`, sorted: test helpers (`testing/`) left out. */
export function sourceFiles(directory: string): string[] {
  const files: string[] = [];
  for (const name of readdirSync(directory).sort()) {
    if (name === 'node_modules' || name === 'testing' || name.startsWith('.'))
      continue;
    const path = join(directory, name);
    if (statSync(path).isDirectory()) files.push(...sourceFiles(path));
    else if (isPageSource(name)) files.push(path);
  }
  return files;
}

/** The name of a call's function: `t` of `t(…)`, `translator.t(…)` and `translator?.t(…)`. */
function calleeName(expression: ts.Expression): string | undefined {
  if (ts.isIdentifier(expression)) return expression.text;
  if (ts.isPropertyAccessExpression(expression)) return expression.name.text;
  return undefined;
}

/**
 * The message keys the code under `directories` uses (#574): the first argument of each call of
 * a function named `t` or `rich`, read from each file's syntax tree. Paths are reported relative
 * to `root`.
 */
export function extractMessageKeys(
  directories: readonly string[],
  root: string
): Extraction {
  const keys: KeyUse[] = [];
  const dynamic: KeyUse[] = [];
  using compiler = new API();
  for (const file of directories.flatMap(sourceFiles)) {
    const source = compiler.createSourceFile(
      file,
      readFileSync(file, 'utf8')
    ).sourceFile;
    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node)) {
        const name = calleeName(node.expression);
        const [first] = node.arguments;
        if (
          name !== undefined &&
          MESSAGE_FUNCTIONS.has(name) &&
          first !== undefined
        ) {
          const line =
            source.getLineAndCharacterOfPosition(first.getStart(source)).line +
            1;
          const at = `${relative(root, file)}:${line}`;
          if (
            ts.isStringLiteral(first) ||
            ts.isNoSubstitutionTemplateLiteral(first)
          ) {
            keys.push({ key: first.text, at });
          } else {
            dynamic.push({ key: first.getText(source), at });
          }
        }
      }
      node.forEachChild(visit);
    };
    visit(source);
  }
  return { keys, dynamic };
}

/** The keys `extraction` uses that `catalog` lacks, each with where it is used. */
export function missingKeys(
  extraction: Extraction,
  catalog: CatalogLike
): KeyUse[] {
  return extraction.keys.filter((use) => !Object.hasOwn(catalog, use.key));
}

/** The keys of `catalog` that none of the extractions uses. */
export function unusedKeys(
  catalog: CatalogLike,
  extractions: readonly Extraction[]
): string[] {
  const used = new Set(
    extractions.flatMap((extraction) => extraction.keys.map((use) => use.key))
  );
  return Object.keys(catalog).filter((key) => !used.has(key));
}
