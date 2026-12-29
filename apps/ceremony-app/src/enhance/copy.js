// The error pages' copy button: see scripts.ts. Shipped as written, so kept small.
(() => {
  // The Clipboard API, on a secure context only: without it the button stays hidden.
  const clipboard = navigator.clipboard;
  if (!clipboard) return;
  for (const button of document.querySelectorAll(
    'button[data-copy-trace-id]'
  )) {
    const line = button.parentElement;
    const code = line.querySelector('[data-trace-id]');
    const status = line.querySelector('[data-copy-status]');
    if (!code || !status) continue;
    let timer;
    button.addEventListener('click', () => {
      clipboard.writeText(code.textContent).then(
        () => {
          status.textContent = button.dataset.copied;
          clearTimeout(timer);
          timer = setTimeout(() => (status.textContent = ''), 5000);
        },
        () => {
          // Not allowed: the trace id is still selected whole by one click.
        }
      );
    });
    button.hidden = false;
  }
})();
