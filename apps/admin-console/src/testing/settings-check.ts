/**
 * The settings check of the admin console (#678, ADR-020 §5 criteria 1 and 2),
 * for tests: every realm policy setting a screen renders has, in the settings
 * metadata (#589), a one-sentence explanation and a docs.qauth.dev link.
 *
 * {@link extractRenderedSettings} reads the console's source and finds each
 * setting a screen renders: the `path` of each `<RealmSettingRow>` and the
 * argument of each `realmPolicySetting(…)` call. A path that is not a literal
 * cannot be checked, so it is reported too. {@link checkRenderedSettings} then
 * holds each against the metadata.
 *
 * Test code only: it reads files and parses TypeScript, which no page does.
 */
import { readFileSync } from 'node:fs';
import { relative } from 'node:path';

import type { RealmPolicySettingsFile } from '@qauth-labs/shared-admin-settings';
import { sourceFiles } from '@qauth-labs/ui/i18n/testing';
import * as ts from 'typescript';

/** The components a screen renders a setting with: their `path` names it. */
const SETTING_COMPONENTS = new Set(['RealmSettingRow']);

/** The functions whose first argument names a setting. */
const SETTING_FUNCTIONS = new Set(['realmPolicySetting']);

/** The docs link of a setting, as the metadata generator requires it. */
const DOCS_LINK_PATTERN = /^https:\/\/docs\.qauth\.dev\/\S*$/;

/** One use of a setting: its path, or the expression that names it, and where. */
export interface SettingUse {
  readonly path: string;
  readonly at: string;
}

export interface SettingExtraction {
  /** The settings named by a literal. */
  readonly paths: SettingUse[];
  /** The settings named by an expression, which the check cannot read. */
  readonly dynamic: SettingUse[];
}

/**
 * Whether `text` is one sentence: a line of at most 300 characters that ends
 * with a full stop, with no second sentence after it. The rule of the
 * metadata generator (`isOneSentence` of `@qauth-labs/server-realm-policy`).
 */
export function isOneSentence(text: unknown): text is string {
  return (
    typeof text === 'string' &&
    text.length > 0 &&
    text.length <= 300 &&
    text === text.trim() &&
    !/[\r\n]/.test(text) &&
    text.endsWith('.') &&
    !/[.!?]\s+[A-Z]/.test(text)
  );
}

function tagName(node: ts.JsxOpeningLikeElement): string {
  return node.tagName.getText();
}

function literalOf(expression: ts.Expression | undefined): string | undefined {
  if (expression === undefined) return undefined;
  if (ts.isStringLiteral(expression) || ts.isNoSubstitutionTemplateLiteral(expression)) {
    return expression.text;
  }
  return undefined;
}

/**
 * The settings the screens under `directories` render, read from each file's
 * syntax tree. Tests and test helpers are left out. Paths are reported
 * relative to `root`.
 */
export function extractRenderedSettings(
  directories: readonly string[],
  root: string
): SettingExtraction {
  const paths: SettingUse[] = [];
  const dynamic: SettingUse[] = [];
  for (const file of directories.flatMap(sourceFiles)) {
    const source = ts.createSourceFile(
      file,
      readFileSync(file, 'utf8'),
      ts.ScriptTarget.Latest,
      true,
      file.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
    );
    const record = (node: ts.Node, path: string | undefined, text: string) => {
      const line = source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1;
      const at = `${relative(root, file)}:${line}`;
      if (path === undefined) dynamic.push({ path: text, at });
      else paths.push({ path, at });
    };
    const visit = (node: ts.Node): void => {
      if (
        (ts.isJsxSelfClosingElement(node) || ts.isJsxOpeningElement(node)) &&
        SETTING_COMPONENTS.has(tagName(node))
      ) {
        const attribute = node.attributes.properties.find(
          (property): property is ts.JsxAttribute =>
            ts.isJsxAttribute(property) && property.name.getText() === 'path'
        );
        const spread = node.attributes.properties.some(ts.isJsxSpreadAttribute);
        const initializer = attribute?.initializer;
        if (initializer === undefined) {
          record(node, undefined, spread ? `${tagName(node)} {...spread}` : tagName(node));
        } else if (ts.isStringLiteral(initializer)) {
          record(initializer, initializer.text, initializer.getText(source));
        } else if (ts.isJsxExpression(initializer)) {
          record(initializer, literalOf(initializer.expression), initializer.getText(source));
        } else {
          record(initializer, undefined, initializer.getText(source));
        }
      }
      if (
        ts.isCallExpression(node) &&
        ts.isIdentifier(node.expression) &&
        SETTING_FUNCTIONS.has(node.expression.text)
      ) {
        const [first] = node.arguments;
        // The definition's own parameter is no use: only calls name a setting.
        record(node, literalOf(first), first?.getText(source) ?? node.getText(source));
      }
      ts.forEachChild(node, visit);
    };
    visit(source);
  }
  return { paths, dynamic };
}

/** What is wrong with one setting of the metadata; empty when nothing is. */
export function settingProblems(setting: {
  readonly path: string;
  readonly summary?: unknown;
  readonly docs?: unknown;
}): string[] {
  const problems: string[] = [];
  if (!isOneSentence(setting.summary)) {
    problems.push(`${setting.path}: the metadata gives it no one-sentence explanation`);
  }
  if (typeof setting.docs !== 'string' || !DOCS_LINK_PATTERN.test(setting.docs)) {
    problems.push(`${setting.path}: the metadata gives it no https://docs.qauth.dev/ link`);
  }
  return problems;
}

/**
 * What is wrong with the settings the screens render, one line per problem:
 * a setting the metadata lacks, one it gives no explanation or docs link, and
 * one named by an expression the check cannot read. Empty when nothing is.
 */
export function checkRenderedSettings(
  extraction: SettingExtraction,
  metadata: Pick<RealmPolicySettingsFile, 'settings'>
): string[] {
  const byPath = new Map(metadata.settings.map((setting) => [setting.path, setting]));
  const problems: string[] = [];
  for (const use of extraction.paths) {
    const setting = byPath.get(use.path);
    if (setting === undefined) {
      problems.push(`${use.at}: ${use.path} is not a setting of the metadata`);
      continue;
    }
    problems.push(...settingProblems(setting).map((problem) => `${use.at}: ${problem}`));
  }
  for (const use of extraction.dynamic) {
    problems.push(`${use.at}: name the setting with a literal path, not ${use.path}`);
  }
  return problems;
}
