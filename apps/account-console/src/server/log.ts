/**
 * The account console's log: one JSON object per line on stderr, as the auth
 * server's pino lines are, so the same collector reads both. The console logs
 * what an operator must act on, never a request in the normal course.
 *
 * Nothing secret reaches it: a field never carries a cookie, a header's value,
 * a query string or the session secret.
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
    app: 'account-console',
    msg: message,
  };
  for (const [name, value] of Object.entries(fields)) {
    if (value === undefined) continue;
    line[name] = typeof value === 'string' ? value.slice(0, FIELD_MAX) : value;
  }
  process.stderr.write(`${JSON.stringify(line)}\n`);
};
