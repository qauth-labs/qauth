// The recovery codes page's script: see scripts.ts. Shipped as written, so kept small.
(() => {
  const list = document.querySelector('ol[data-codes]');
  const form = document.querySelector('form[action$="/answer"]');
  if (!list || !form) return;
  const json = 'application/json';
  const shown = () => {
    for (const el of document.querySelectorAll('[data-codes-unshown]'))
      el.hidden = true;
    for (const el of document.querySelectorAll('[data-codes-shown]'))
      el.hidden = false;
  };
  let url;
  // The set's codes: the step's personal data, which needs the flow cookie. This read takes them.
  fetch(form.action.replace(/answer$/, 'personal'), {
    headers: { accept: json },
  })
    .then(async (r) => {
      if (!r.ok) {
        // Another read took them (a download, another tab): say they were shown.
        if (r.status == 410 && (await r.json()).code == 'already_shown')
          shown();
        return;
      }
      const { step, data } = await r.json();
      const codes = (data[step] || {}).codes;
      if (
        !Array.isArray(codes) ||
        codes.some((code) => typeof code != 'string')
      )
        return;
      for (const code of codes)
        list.appendChild(document.createElement('li')).textContent = code;
      list.parentElement.hidden = false;
      const text = codes.map((code) => `${code}\n`).join('');
      // The server keeps them no longer: the download is the codes read here.
      url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
      const link = document.querySelector('a[data-download-codes]');
      if (link) link.href = url;
      const status = document.querySelector('[data-codes-status]');
      const copy = document.querySelector('button[data-copy-codes]');
      // The Clipboard API, on a secure context only: without it the button stays hidden.
      if (copy && navigator.clipboard) {
        copy.addEventListener('click', () =>
          navigator.clipboard.writeText(text).then(
            () => status && (status.textContent = copy.dataset.copied),
            () => undefined
          )
        );
        copy.hidden = false;
      }
      const print = document.querySelector('button[data-print-codes]');
      if (print) {
        print.addEventListener('click', () => window.print());
        print.hidden = false;
      }
    })
    .catch(() => {
      // No read: the page stays as the server drew it, with the download.
    });
  // Leaving the page drops the codes it read, so a page the browser keeps for "back" holds none.
  // A page whose read failed keeps the download: the server still holds the codes.
  addEventListener('pagehide', () => {
    list.replaceChildren();
    if (!url) return;
    URL.revokeObjectURL(url);
    shown();
  });
})();
