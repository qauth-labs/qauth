/**
 * Pinned container images (#1547): every image a Dockerfile, a Compose file
 * or a workflow names carries its tag and its digest, `tag@sha256:…`.
 *
 * A tag can be pushed again, so a tag alone does not say which bytes run. The
 * digest does. The tag stays beside it for the reader, and because Dependabot
 * looks up the newer digest of the tag it finds there
 * (`.github/dependabot.yml`).
 *
 * The files are read line by line, not parsed. What cannot be read as a
 * pinned image is refused rather than skipped, so an unusual spelling cannot
 * hide one: a `FROM` with a build argument, say, or an unclosed quote.
 *
 * `uses:` in a workflow is the ground of `scripts/action-refs`.
 *
 * Zero runtime dependencies — no imports at all.
 */

/** `name:tag@sha256:<64 hex digits>`, with a registry and its port or without. */
const PINNED = /^[\w.-]+(?::\d+)?(?:\/[\w.-]+)*:[\w][\w.-]*@sha256:[0-9a-f]{64}$/;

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

    const from = /^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?/i.exec(content);
    if (from !== null) {
      if (!stages.has(from[1].toLowerCase())) add(from[1]);
      if (from[2] !== undefined) stages.add(from[2].toLowerCase());
      continue;
    }
    // A stage by its name or its number, or an image.
    for (const [, source] of content.matchAll(/(?:--|[,=])from=([^\s,]+)/gi)) {
      if (!/^\d+$/.test(source) && !stages.has(source.toLowerCase())) add(source);
    }
  }
  return images;
}

/**
 * Every image a Compose file or a workflow names under an `image:` key.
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
    const key = /^\s*(?:-\s+)?["']?image["']?\s*:(?:\s+(.*))?$/.exec(content);
    if (key === null) continue;
    // In a plain YAML value a comment starts at a `#` after whitespace.
    const value = (key[1] ?? '').replace(/(?:^|\s)#.*$/, '').trim();
    const image = value.replace(/^(["'])(.*)\1$/, '$2');
    if (['', 'true', 'false'].includes(image) || image.startsWith('${{')) continue;

    const variable = /^\$\{\w+(?::?([-?])(.*))?\}$/.exec(image);
    if (variable === null) images.push({ line: index + 1, image });
    else if (variable[1] === '-') images.push({ line: index + 1, image: variable[2] });
  }
  return images;
}
