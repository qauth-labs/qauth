// The code page's "Send a new code": see scripts.ts. Shipped as written, so kept small.
{
  // Disabled until the read's resend_after has passed; then it works, and the line that says when goes.
  for (const button of document.querySelectorAll('[data-resend-after]')) {
    const wait = +button.dataset.resendAfter;
    if (!(wait > 0)) continue;
    button.disabled = true;
    setTimeout(() => {
      button.disabled = false;
      button.removeAttribute('aria-describedby');
      button.form
        .querySelector('[data-resend-wait]')
        ?.setAttribute('hidden', '');
    }, wait * 1000);
  }
}
