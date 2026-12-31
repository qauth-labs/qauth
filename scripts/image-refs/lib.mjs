/**
 * Pinned container images (#1547): every image a Dockerfile builds on, a
 * Compose file runs or a workflow's `image:` or `container:` names carries its
 * tag and its digest, `tag@sha256:…`, and so does the BuildKit that
 * `docker/setup-buildx-action` starts (#1858).
 *
 * A tag can be pushed again, so a tag alone does not say which bytes run. The
 * digest does. The tag stays beside it for the reader, and because Dependabot
 * looks up the newer digest of the tag it finds there
 * (`.github/dependabot.yml`).
 *
 * The files are read line by line, not parsed. A value that is not a pinned
 * image is refused, also when it cannot be read: a `FROM` with a build
 * argument, say, or an unclosed quote. Not seen are an `image:` whose value
 * stands on the next line or inside a workflow expression, and an image that a
 * command names (`docker run node:26` in a `run:` step). `uses:` in a workflow
 * is the ground of `scripts/action-refs`.
 *
 * Zero runtime dependencies — no imports at all.
 */

/** `name:tag@sha256:<64 hex digits>`, with a registry and its port or without. */
const PINNED =
  /^[\w.-]+(?::\d+)?(?:\/[\w.-]+)*:[\w][\w.-]*@sha256:[0-9a-f]{64}$/;

/** An `image` or `container` key inside a flow mapping; group 1 is its value. */
const FLOW_IMAGE = /[{,]\s*["']?(?:image|container)["']?\s*:\s+([^,}]+)/g;

/** Whether `image` names a tag and a digest. */
export const isPinned = (image) => PINNED.test(image);

/**
 * Every image a Dockerfile names: in `FROM`, in the `--from` of a `COPY` or a
 * mount, and in a `# syntax=` line. `scratch` and a stage of the same file are
 * not images.
 *
 * A `# syntax=` line counts wherever it stands. BuildKit obeys it only at the
 * top of the file, but one further down is one edit away from that.
 *
 * @param {string} text the Dockerfile's contents
 * @returns {{ line: number, image: string }[]} in file order; `line` counts from 1
 */
export function dockerfileImages(text) {
  const images = [];
  const stages = new Set(['scratch']);
  for (const [index, content] of text.split(/\r?\n/).entries()) {
    const add = (image) => images.push({ line: index + 1, image });

    const syntax = /^\s*#\s*syntax\s*=\s*(.*?)\s*$/i.exec(content);
    if (syntax !== null) add(syntax[1]);
    if (/^\s*#/.test(content)) continue;

    const from = /^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?/i.exec(
      content
    );
    if (from !== null) {
      if (!stages.has(from[1].toLowerCase())) add(from[1]);
      if (from[2] !== undefined) stages.add(from[2].toLowerCase());
      continue;
    }
    // A stage by its name or its number, or an image.
    for (const [, source] of content.matchAll(/(?:--|[,=])from=([^\s,]+)/gi)) {
      if (!/^\d+$/.test(source) && !stages.has(source.toLowerCase()))
        add(source);
    }
  }
  return images;
}

/**
 * Every image a Compose file or a workflow names under an `image:` key, or a
 * workflow under the short form `container: <image>`, in a block or a flow
 * mapping (`{ image: … }`).
 *
 * Skipped are the values that name no image of this repository's choosing: a
 * variable with no default (`${QAUTH_AUTH_SERVER_IMAGE:?…}`, which whoever runs
 * the file sets), a workflow expression, and a workflow's own `image:` keys
 * that hold a flag or start a list. A variable's default is an image.
 *
 * @param {string} text the file's contents
 * @returns {{ line: number, image: string }[]} in file order; `line` counts from 1
 */
export function yamlImages(text) {
  const images = [];
  for (const [index, content] of text.split(/\r?\n/).entries()) {
    // In a plain YAML value a comment starts at a `#` after whitespace.
    const code = content.replace(/(?:^|\s)#.*$/, '');
    const key =
      /^\s*(?:-\s+)?["']?(?:image|container)["']?\s*:(?:\s+(.*))?$/.exec(code);
    const values =
      key !== null && !/^\{/.test(key[1] ?? '')
        ? [key[1] ?? '']
        : [...code.matchAll(FLOW_IMAGE)].map(([, value]) => value);
    for (const value of values) {
      const image = value.trim().replace(/^(["'])(.*)\1$/, '$2');
      if (['', 'true', 'false'].includes(image) || image.startsWith('${{'))
        continue;

      const variable = /^\$\{\w+(?::?([-?])(.*))?\}$/.exec(image);
      if (variable === null) images.push({ line: index + 1, image });
      else if (variable[1] === '-')
        images.push({ line: index + 1, image: variable[2] });
    }
  }
  return images;
}

/** A step's `uses: docker/setup-buildx-action@…`; the owner's name has no case. */
const SETUP_BUILDX =
  /^\s*(?:-\s+)?uses:\s*["']?docker\/setup-buildx-action(?:@|["']?\s*$)/i;

/**
 * The BuildKit image of every `docker/setup-buildx-action` step of a workflow
 * or an action: the `image=` of its `driver-opts`. A step that names none has
 * the image `''`, which is not pinned: the action then starts whatever BuildKit
 * is current that day.
 *
 * @param {string} text the file's contents
 * @returns {{ line: number, image: string }[]} in file order; `line` counts
 *   from 1 and is that of the `uses:`
 */
export function buildkitImages(text) {
  const images = [];
  const lines = text
    .split(/\r?\n/)
    .map((line) => line.replace(/(?:^|\s)#.*$/, ''));
  const indent = (line) => line.search(/\S/);
  /** The lines from `start` on that stand deeper than `depth`, up to the first that does not. */
  const below = (start, depth) => {
    const end = lines.findIndex(
      (line, index) =>
        index >= start && indent(line) !== -1 && indent(line) <= depth
    );
    return lines.slice(start, end === -1 ? undefined : end);
  };

  for (const [index, line] of lines.entries()) {
    if (!SETUP_BUILDX.test(line)) continue;
    // The step's own keys are as deep as `uses`; its first line has the dash.
    const depth = line.indexOf('uses');
    const starts = (one) => /^\s*-\s/.test(one) && indent(one) < depth;
    let first = index;
    while (first > 0 && !starts(lines[first])) first -= 1;
    const step = [
      lines[first].replace('-', ' '),
      ...below(first + 1, depth - 1),
    ];
    const at = step.findIndex((one) => /^\s*driver-opts:/.test(one));
    const options =
      at === -1 ? [] : [step[at], ...below(first + at + 1, indent(step[at]))];
    const named = [
      ...options.join('\n').matchAll(/(?:^|[\s"',:])image=([^\s"',]*)/g),
    ].map(([, image]) => image);
    for (const image of named.length === 0 ? [''] : named)
      images.push({ line: index + 1, image });
  }
  return images;
}
