// The approval page's script: see scripts.ts. Shipped as written, so kept small.
(() => {
  const page = document.querySelector('[data-approval]');
  if (!page) return;
  const one = (name) => page.querySelector(`[data-approval-${name}]`);
  const approve = page.querySelector('form[data-passkey] [data-passkey-start]');
  const time = one('expires');
  const fail = () => {
    one('pending').hidden = true;
    one('failed').hidden = false;
  };
  let shown;
  let over;
  // When the request expires, counted down from the time the server left it when it drew the
  // page, so a browser clock set wrong moves no deadline; then "Approve" is off for good.
  const drawn = Number(time?.dataset.approvalLeft ?? NaN);
  const deadline = Number.isFinite(drawn)
    ? Date.now() + drawn
    : Date.parse(time?.dateTime);
  const tick = () => {
    const left = deadline - Date.now();
    if (left > 0) {
      time.textContent = new Intl.RelativeTimeFormat(
        document.documentElement.lang,
        {
          numeric: 'auto',
        }
      ).format(Math.ceil(left / 60000), 'minute');
      return setTimeout(tick, left % 60000 || 60000);
    }
    over = true;
    one('expires-line').hidden = true;
    one('expired').hidden = false;
    if (approve) approve.disabled = true;
  };
  if (time) tick();
  // The request: the step's personal data, which sign-in.js read with the flow cookie. Every
  // string is set as text, never as markup; the note stays apart from the operation, quoted.
  Promise.resolve(window.qauthPersonal).then((own) => {
    const op = own?.operation;
    if (
      typeof op?.headline != 'string' ||
      typeof op.id != 'string' ||
      !Array.isArray(op.fields)
    ) {
      return fail();
    }
    const text = (el, value) => {
      if (value) el.textContent = value;
      else el.replaceChildren(one('empty').content.cloneNode(true));
    };
    one('headline').textContent = op.headline;
    one('id').textContent = op.id;
    const list = one('fields');
    for (const field of op.fields) {
      const row = one('field').content.cloneNode(true);
      const part = (name) => row.querySelector(`[data-field=${name}]`);
      part('label').textContent = String(field?.label ?? '');
      text(part('value'), String(field?.value ?? ''));
      if (typeof field?.before == 'string')
        text(part('before-value'), field.before);
      else part('before').remove();
      list.append(row);
    }
    const note = own.note;
    if (
      typeof note?.text == 'string' &&
      note.type == 'quote' &&
      note.source == 'requester'
    ) {
      one('note-text').textContent = note.text;
      one('note').hidden = false;
    }
    for (const el of page.querySelectorAll('[data-approval-own]')) {
      el.hidden = el.dataset.approvalOwn != String(own.ownRequest === true);
    }
    const count = `${own.approvalsRequired}-${own.approvalsGiven}`;
    for (const el of page.querySelectorAll('[data-approval-count]')) {
      el.hidden = el.dataset.approvalCount != count;
    }
    one('pending').hidden = true;
    one('operation').hidden = false;
    shown = true;
    if (approve && !over) approve.disabled = false;
  }, fail);
  // A press before the operation is on the page approves nothing.
  approve?.addEventListener(
    'click',
    (event) => shown || event.stopImmediatePropagation(),
    true
  );
})();
