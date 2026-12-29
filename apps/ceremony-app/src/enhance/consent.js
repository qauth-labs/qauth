// The consent page's script, and the device confirmation page's: see scripts.ts. Shipped as
// written, so kept small.
(() => {
  const allow = document.querySelector(
    'button[value="allow"],button[value="confirm"]'
  );
  if (!allow) return;
  let timer;
  let until = 0;
  let held;
  let touched = false;
  // Marked, not `disabled`: it keeps its place in the tab order, and the focus.
  const mark = (on) => {
    held = on;
    allow.ariaDisabled = on ? 'true' : null;
    allow.style.opacity = on ? '0.5' : '';
  };
  // Allow waits until the page has been in front of the person, with the focus, for a second,
  // and for `more` after a press made meanwhile.
  const hold = (more) => {
    clearTimeout(timer);
    mark(true);
    if (document.hidden || !(touched || document.hasFocus())) return;
    const now = Date.now();
    until = until ? Math.max(until, now + more) : now + 1000;
    timer = setTimeout(() => {
      until = 0;
      mark(false);
    }, until - now);
  };
  const again = () => {
    until = 0;
    hold(0);
  };
  const leave = () => {
    touched = false;
    again();
  };
  allow.form.addEventListener('submit', (event) => {
    if (held && event.submitter == allow) event.preventDefault();
  });
  addEventListener('blur', leave);
  addEventListener('focus', () => hold(0));
  // Something the person must read first is on the page only now.
  addEventListener('qauthshown', again);
  document.addEventListener('visibilitychange', leave);
  // A press while it waits says the page has the person, focus or not, and makes it wait on.
  for (const press of ['pointerdown', 'keydown']) {
    addEventListener(press, () => {
      touched = true;
      if (held) hold(500);
    });
  }
  hold(0);
})();
