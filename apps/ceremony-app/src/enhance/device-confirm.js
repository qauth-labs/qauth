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
    value.textContent = new Intl.ListFormat(lang, { type: 'unit' }).format(known);
    value.nextElementSibling.hidden = false;
  };
  const show = (name) => {
    clearTimeout(late);
    one('loading').hidden = true;
    one('failed').hidden = name != 'failed';
    one('details').hidden = name != 'details';
    one('link').hidden = name == 'details';
    go.disabled = false;
  };
  // Never held back for good by a read that does not end.
  const late = setTimeout(() => show('failed'), 10000);
  go.disabled = true;
  one('loading').hidden = false;
  // Where the request came from: the step's personal data, which sign-in.js read with the flow cookie.
  Promise.resolve(window.qauthPersonal)
    .then((own) => {
      const { location, network, user_agent: agent } = own;
      const country =
        location?.country && new Intl.DisplayNames(lang, { type: 'region' }).of(location.country);
      fill('location', location?.region, country);
      fill('network', network?.name, network?.asn && `AS${network.asn}`);
      fill('user-agent', agent);
      show('details');
    })
    .catch(() => show('failed'));
})();
