/**
 * The exit codes of `qauth` (#532). A script branches on them, so each keeps
 * its meaning: a command that cannot finish its work exits 1, never 0.
 */
export const EXIT = Object.freeze({
  /** The command did what it was asked. */
  ok: 0,
  /** The command failed: the server refused it, or it could not reach the server. */
  error: 1,
  /** The arguments are wrong; nothing was sent. */
  usage: 2,
  /**
   * An import or a split needs an approval: it was filed, its page's URL
   * printed, and nothing was applied. Approve it, then run the command again
   * with `--approval <id>`, or run it with `--wait`.
   */
  approvalRequired: 3,
  /**
   * `realm diff --exit-code`: the realm differs from the file. The plan has a
   * change, or the realm has an item the file leaves out, which `--partial`
   * does not count. `realm check-authority-tree --exit-code`: a client has a
   * setting to change before the Authority Tree is turned on.
   */
  changesPending: 4,
  /**
   * `migrate … --strict`: the files were written, and something of the export
   * is unsupported or left to the operator.
   */
  incomplete: 5,
} as const);

export type ExitCode = (typeof EXIT)[keyof typeof EXIT];
