// The admin enrolment page's script: see scripts.ts. Shipped as written, so kept small.
(() => {
  const form = document.querySelector('form[data-enrolment-start]');
  if (!form) return;
  const token = new URLSearchParams(location.hash.slice(1)).get('token');
  // The token leaves the address bar and this history entry: it stays in the form alone.
  if (location.hash)
    history.replaceState(
      history.state,
      '',
      location.pathname + location.search
    );
  document.querySelector('[data-enrolment-no-script]').hidden = true;
  if (!token || !/^[A-Za-z0-9_-]{1,512}$/.test(token)) {
    document.querySelector('[data-enrolment-missing]').hidden = false;
    return;
  }
  // Nothing starts here: the person presses Continue, which posts the form.
  form.elements.namedItem('token').value = token;
  form.hidden = false;
})();
