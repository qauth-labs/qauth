// The account chooser's script: see scripts.ts. Shipped as written, so kept small.
(() => {
  const page = document.querySelector('[data-chooser]');
  const other = page?.querySelector('[data-chooser-another] form');
  if (!other) return;
  const one = (name) => page.querySelector(`[data-chooser-${name}]`);
  const json = 'application/json';
  const show = (name) => {
    for (const part of ['loading', 'failed', 'ended', 'list']) one(part).hidden = part != name;
    // An ended sign-in leaves nothing to press.
    for (const el of page.querySelectorAll('[data-chooser-open]')) el.hidden = name == 'ended';
  };
  const row = ({ account, identifier, current }, index) => {
    const item = one('row').content.cloneNode(true);
    const part = (name) => item.querySelector(`[data-row="${name}"]`);
    const who = part('identifier');
    const out = part('sign-out');
    item.querySelector('[name="account"]').value = account;
    who.textContent = identifier;
    part(current ? 'signed-in' : 'current').remove();
    // "Sign out of this account", then which one.
    who.id = `account-${index}`;
    out.id = `sign-out-${index}`;
    out.setAttribute('aria-labelledby', `${out.id} ${who.id}`);
    return item;
  };
  // No account left to choose: "Use another account", sent as its button would. The answer the
  // read got is an ended interaction's too, so this one says which: it is refused the same way.
  const useAnother = async () => {
    const r = await fetch(other.action, {
      method: 'POST',
      headers: { 'content-type': json, accept: json },
      body: JSON.stringify(Object.fromEntries(new FormData(other))),
    });
    if (r.status == 410) return show('ended');
    const { result, location: next } = await r.json();
    if (!r.ok || result != 'redirect') throw r;
    location.replace(next);
  };
  show('loading');
  // The accounts on this browser: the step's personal data, which needs the flow cookie.
  fetch(other.action.replace(/answer$/, 'personal'), { headers: { accept: json } })
    .then(async (r) => {
      if (r.status == 410) return useAnother();
      if (!r.ok) throw r;
      const { step, data } = await r.json();
      one('list').replaceChildren(...data[step].accounts.map(row));
      show('list');
    })
    .catch(() => show('failed'));
})();
