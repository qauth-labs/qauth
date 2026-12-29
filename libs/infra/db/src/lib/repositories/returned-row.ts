/**
 * The first row of a statement that always returns one: an insert with
 * `returning()`, a count, a read that yields its row even for an empty page.
 *
 * @param rows - What the statement returned.
 * @param statement - Names the statement in the error.
 * @returns The first row.
 * @throws Error when the statement returned no row.
 */
export function returnedRow<Row>(rows: readonly Row[], statement: string): Row {
  const [row] = rows;
  if (row === undefined) throw new Error(`${statement}: no row was returned`);
  return row;
}
