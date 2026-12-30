// The device confirmation page's script: see scripts.ts. Shipped as written, so kept small.
(() => {
  const page = document.querySelector('[data-device]');
  const go = page?.querySelector('button[value="confirm"]');
  if (!go) return;
  const one = (name) => page.querySelector(`[data-device-${name}]`);
  const lang = document.documentElement.lang;
  // What is known of a row, as text, with who declared it; a row nothing is known of stays as drawn.
  const fill = (name, ...parts) => {
    const known = parts.filter(Boolean);
    if (!known.length) return;
    const value = one(name);
    value.textContent = new Intl.ListFormat(lang, { type: 'unit' }).format(
      known
    );
    value.nextElementSibling.hidden = false;
  };
  // One of loading, details and failed; only the details let the person go on.
  const show = (name) => {
    clearTimeout(late);
    for (const part of ['loading', 'details', 'failed'])
      one(part).hidden = part != name;
    one('loaded').hidden = name != 'details';
    go.disabled = name != 'details';
    // consent.js holds Continue for a second from here.
    if (!go.disabled) dispatchEvent(new Event('qauthshown'));
  };
  // A read that does not end has failed, until it does.
  const late = setTimeout(() => show('failed'), 10000);
  one('text').hidden = true;
  one('loading').hidden = false;
  go.disabled = true;
  // Where the request came from: the step's personal data, which sign-in.js read with the flow cookie.
  Promise.resolve(window.qauthPersonal)
    .then((own) => {
      const { location, network, user_agent: agent } = own;
      const country =
        location?.country &&
        new Intl.DisplayNames(lang, { type: 'region' }).of(location.country);
      fill('location', location?.region, country);
      fill('network', network?.name, network?.asn && `AS${network.asn}`);
      fill('user-agent', agent);
      show('details');
    })
    .catch(() => show('failed'));
})();
