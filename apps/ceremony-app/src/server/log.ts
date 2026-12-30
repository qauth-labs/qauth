/**
 * The ceremony app's log: one JSON object per line on stderr, as the auth
 * server's pino lines are, so the same collector reads both. The app logs
 * what an operator must act on, never a request in the normal course.
 *
 * Nothing secret reaches it: the app holds no secret, and a field never
 * carries a cookie's value, a query string or an interaction id
 * (`routeOf`).
 */
export type LogLevel = 'info' | 'warn' | 'error';

export type LogFields = Readonly<
  Record<string, string | number | boolean | undefined>
>;

export type Logger = (
  level: LogLevel,
  message: string,
  fields?: LogFields
) => void;

/** The longest string a field keeps; the rest is cut, so a request cannot flood the log. */
const FIELD_MAX = 256;

export const consoleLogger: Logger = (level, message, fields = {}) => {
  const line: Record<string, string | number | boolean> = {
    level,
    time: new Date().toISOString(),
    app: 'ceremony-app',
    msg: message,
  };
  for (const [name, value] of Object.entries(fields)) {
    if (value === undefined) continue;
    line[name] = typeof value === 'string' ? value.slice(0, FIELD_MAX) : value;
  }
  process.stderr.write(`${JSON.stringify(line)}\n`);
};

/**
 * A request path as the log may hold it: an interaction id is a capability to
 * read the interaction's step (ADR-019 Decision 6), so each path segment of
 * its shape (43 base64url characters) is written `{id}`.
 */
export function routeOf(pathname: string): string {
  return pathname
    .split('/')
    .map((segment) => (/^[A-Za-z0-9_-]{43}$/.test(segment) ? '{id}' : segment))
    .join('/');
}
