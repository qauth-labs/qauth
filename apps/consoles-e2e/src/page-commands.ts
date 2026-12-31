/** A step of a walkthrough: a `###` heading and the commands under it. */
export interface PageStep {
  /** The heading's text, such as `2. Start the stack`. */
  readonly title: string;
  /** Each `bash` block of the step, as the page shows it. */
  readonly commands: readonly string[];
}

/** A code block of a docs page. */
export interface PageBlock {
  /** The language after the opening fence, such as `sh`. */
  readonly language: string;
  /** The file the page names it (`title="…"`), or undefined. */
  readonly title: string | undefined;
  readonly text: string;
}

/** The code blocks of a docs page, in the page's order and as it shows them. */
export function blocksOf(markdown: string): PageBlock[] {
  return Array.from(
    markdown.matchAll(/^```(\w+)(?: title="([^"]+)")?\n([^]*?)\n```$/gm),
    ([, language = '', title, text = '']) => ({ language, title, text })
  );
}

/** The commands of a docs page that run in the stack's containers. */
export function stackCommandsOf(markdown: string): string[] {
  return blocksOf(markdown)
    .filter(
      ({ language, text }) =>
        language === 'sh' && /^docker compose exec /m.test(text)
    )
    .map(({ text }) => text);
}

/** A Markdown heading's level and text, or undefined for any other line. */
function headingOf(
  line: string
): { readonly level: number; readonly text: string } | undefined {
  const [, marks, text] = /^(#{1,6}) (.+)$/.exec(line) ?? [];
  return marks === undefined || text === undefined
    ? undefined
    : { level: marks.length, text: text.trim() };
}

/**
 * The steps under the `##` heading `section` of a docs page, each with its
 * `bash` blocks, in the page's order. The suite runs what the page says, so
 * a command that stops working fails here instead of on an operator.
 *
 * @throws when the page has no such section, when a code block is not closed,
 *   and when the section shows a `bash` block outside every step or a block
 *   in another shell's name, which the suite would not run
 */
export function stepsOf(markdown: string, section: string): PageStep[] {
  const steps: { title: string; commands: string[] }[] = [];
  let inSection = false;
  let found = false;
  let fence:
    | { readonly language: string; readonly lines: string[] }
    | undefined;

  for (const line of markdown.split('\n')) {
    if (fence !== undefined) {
      if (line !== '```') {
        fence.lines.push(line);
        continue;
      }
      if (inSection) {
        if (fence.language !== 'bash') {
          throw new Error(
            `"${section}" has a code block marked "${fence.language}", not bash`
          );
        }
        const step = steps.at(-1);
        if (step === undefined)
          throw new Error(`"${section}" has a bash block before its steps`);
        step.commands.push(fence.lines.join('\n'));
      }
      fence = undefined;
      continue;
    }
    if (line.startsWith('```')) {
      fence = { language: line.slice(3).trim(), lines: [] };
      continue;
    }
    const heading = headingOf(line);
    if (heading === undefined) continue;
    if (heading.level <= 2) {
      inSection = heading.level === 2 && heading.text === section;
      found ||= inSection;
    } else if (inSection && heading.level === 3) {
      steps.push({ title: heading.text, commands: [] });
    }
  }
  if (fence !== undefined)
    throw new Error('the page has a code block that is not closed');
  if (!found) throw new Error(`the page has no section "${section}"`);
  return steps;
}
