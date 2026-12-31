/**
 * An unexpected error as an operator command prints it, for every command of
 * the server's image that reads the database: what failed, and never the SQL
 * or a value of a query (#1852). drizzle-orm's error of a failed query quotes
 * both in its message, a sealed key or a secret's hash among the values, and
 * a command's output ends up in a terminal's history or a CI log. The stack
 * repeats the message, so no command prints it either.
 */
export function describeCommandError(error: unknown): string {
  if (!(error instanceof Error)) return String(error);
  if (!isFailedQuery(error)) return nameAndMessage(error);
  const { cause } = error;
  return cause instanceof Error
    ? `the database refused a query: ${withoutValues(nameAndMessage(cause), error.params)}`
    : 'the database refused a query';
}

/** drizzle-orm's `DrizzleQueryError`: a bundle may rename the class, so its members tell. */
function isFailedQuery(
  error: Error
): error is Error & { readonly params?: unknown } {
  return error.constructor.name === 'DrizzleQueryError' || 'params' in error;
}

/**
 * The error's name and message. A connection refused at every address of a
 * host is an `AggregateError` without a message: its first error has one.
 */
function nameAndMessage(error: Error): string {
  const [first] = error instanceof AggregateError ? error.errors : [];
  return error.message === '' && first instanceof Error
    ? nameAndMessage(first)
    : `${error.name}: ${error.message}`;
}

/**
 * PostgreSQL's message with each of the query's values taken out. It quotes
 * a value it cannot read: `invalid input syntax for type uuid: "…"`.
 */
function withoutValues(message: string, params: unknown): string {
  return (Array.isArray(params) ? params : []).reduce<string>(
    (text, value) => text.replaceAll(`"${String(value)}"`, '"…"'),
    message
  );
}
