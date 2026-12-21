/**
 * Run `then` once the browser has drawn twice: after a closed dialog has
 * given the focus back to its button (React Aria does it a frame after the
 * dialog unmounts), so that whatever `then` focuses, or takes away, is not
 * undone by the return (#686, #687).
 */
export function afterFocusReturns(then: () => void): void {
  requestAnimationFrame(() => requestAnimationFrame(then));
}
