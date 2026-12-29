// The account chooser's script: see scripts.ts. Shipped as written, so kept small.
(() => {
  const page = document.querySelector('[data-chooser]');
  const other = page?.querySelector('[data-chooser-another] form');
  if (!other) return;
  const one = (name) => page.querySelector(`[data-chooser-${name}]`);
  const json = 'application/json';
  const show = (name) => {
    for (const part of ['loading', 'failed', 'ended', 'list'])
      one(part).hidden = part != name;
    // An ended sign-in leaves nothing to press.
    for (const el of page.querySelectorAll('[data-chooser-open]'))
      el.hidden = name == 'ended';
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
  // Each answer's body is read, a refusal's too, so the request ends with it.
  const ask = async (url, init) => {
    const r = await fetch(url, init);
    const body = await r.json();
    if (!r.ok && r.status != 410) throw r;
    return r.ok ? body : undefined;
  };
  // No account left to choose: "Use another account", sent as its button would. The answer the
  // read got is an ended interaction's too, so this one says which: it is refused the same way.
  const useAnother = async () => {
    const answer = await ask(other.action, {
      method: 'POST',
      headers: { 'content-type': json, accept: json },
      body: JSON.stringify(Object.fromEntries(new FormData(other))),
    });
    if (!answer) return show('ended');
    if (answer.result != 'redirect') throw answer;
    location.replace(answer.location);
  };
  show('loading');
  // The accounts on this browser: the step's personal data, which needs the flow cookie.
  ask(other.action.replace(/answer$/, 'personal'), {
    headers: { accept: json },
  })
    .then((read) => {
      if (!read) return useAnother();
      one('list').replaceChildren(...read.data[read.step].accounts.map(row));
      show('list');
    })
    .catch(() => show('failed'));
})();
