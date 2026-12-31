import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

/**
 * One place moves the focus around a review (#1846): `ChangeReview` with `review-focus.ts`. A page that did it too
 * would take the focus from where the review gives it, so the app's own code is read for what a copy looks like.
 */

const SOURCE_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const SHARED = ['components/administration.tsx', 'components/review-focus.ts'];

/** What a page that focuses a review by itself has in it. */
const COPIES: Readonly<Record<string, RegExp>> = {
  'a block of its own around the review, able to take the focus':
    /tabIndex=\{-1\}[^<]*>\s*(?:<ChangeReview\b|\{\w*review\w*\.element\})/i,
  'the ref of a review': /\breview\w*Ref\b/i,
  'a focus() on a review': /\breview\w*(?:\??\.\w+)*\??\.focus\(/i,
  'a look-up of the review on the page': /querySelector[^;]*\[data-change/,
  'the hook of the shared review': /\buseReviewFocus\b/,
};

const copiesIn = (text: string) =>
  Object.keys(COPIES).filter((what) => COPIES[what]?.test(text) === true);

const sources = readdirSync(SOURCE_ROOT, { recursive: true, encoding: 'utf8' })
  .filter((path) => /\.tsx?$/.test(path) && !/\.test\.tsx?$/.test(path))
  .filter((path) => !path.startsWith('testing'))
  .map((path) => ({
    path: relative(SOURCE_ROOT, join(SOURCE_ROOT, path)).replaceAll('\\', '/'),
    text: readFileSync(join(SOURCE_ROOT, path), 'utf8'),
  }));

describe('the focus around a review', () => {
  it('is moved by the shared component alone', () => {
    const pages = sources.filter(({ path }) => !SHARED.includes(path));
    expect(
      pages.filter(({ text }) => text.includes('<ChangeReview')).length
    ).toBeGreaterThan(15);
    expect(
      pages.flatMap(({ path, text }) =>
        copiesIn(text).map((what) => `${path}: ${what}`)
      )
    ).toEqual([]);
  });

  it('would be found in a page that moves it too', () => {
    const effect =
      'useEffect(() => { if (review !== null) reviewRef.current?.focus(); }, [review]);';
    expect(copiesIn(effect)).toEqual([
      'the ref of a review',
      'a focus() on a review',
    ]);
    expect(
      copiesIn(
        '<div ref={ref} tabIndex={-1} className="outline-none">\n  <ChangeReview'
      )
    ).toEqual(['a block of its own around the review, able to take the focus']);
    expect(copiesIn('<div tabIndex={-1}>{review.element}</div>')).toHaveLength(
      1
    );
  });
});
