// The passkey screens' script: see scripts.ts. Shipped as written, so kept small.
(() => {
  const forms = document.querySelectorAll('form[data-passkey]');
  const cred = navigator.credentials;
  const PKC = window.PublicKeyCredential;
  // No WebAuthn: the controls stay hidden and the notes that say so stay shown.
  if (!forms.length || !PKC || !cred) return;
  for (const el of document.querySelectorAll('[data-passkey-unsupported]'))
    el.hidden = true;
  for (const el of document.querySelectorAll('[data-passkey-control]'))
    el.hidden = false;
  const b64 = (buffer) =>
    btoa(String.fromCharCode(...new Uint8Array(buffer)))
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');
  const bytes = (text) =>
    Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), (c) =>
      c.charCodeAt(0)
    );
  // PublicKeyCredential.toJSON(), which not every browser has.
  const json = (c) => {
    const r = c.response;
    const out = { id: c.id, rawId: b64(c.rawId), type: c.type, response: {} };
    out.clientExtensionResults = c.getClientExtensionResults();
    if (typeof c.authenticatorAttachment == 'string') {
      out.authenticatorAttachment = c.authenticatorAttachment;
    }
    out.response.clientDataJSON = b64(r.clientDataJSON);
    if (r.attestationObject) {
      out.response.attestationObject = b64(r.attestationObject);
      out.response.transports = r.getTransports?.() || [];
    } else {
      out.response.authenticatorData = b64(r.authenticatorData);
      out.response.signature = b64(r.signature);
      if (r.userHandle) out.response.userHandle = b64(r.userHandle);
    }
    return out;
  };
  // A name the contract takes: no <, >, control, format or filler character, trimmed, 64 units.
  const clean = (name) => {
    let kept = '';
    for (const ch of name
      .replace(/[<>\p{C}\p{Zl}\p{Zp}\u115F\u1160\u3164\uFFA0]/gu, '')
      .trim()) {
      if (kept.length + ch.length > 64) break;
      kept += ch;
    }
    return kept.trim();
  };
  // The user entity and the passkeys to exclude: the personal data sign-in.js reads.
  let personal;
  let conditional;
  const creates = document.querySelectorAll(
    'form[data-passkey=create] [data-passkey-start]'
  );
  for (const button of creates) button.disabled = true;
  const ready = Promise.resolve(window.qauthPersonal).then((own) => {
    personal = own;
    for (const button of creates) button.disabled = !personal?.user;
  });
  const optionsOf = (form) => {
    const o = JSON.parse(form.dataset.options);
    if (form.dataset.passkey == 'get')
      return { ...o, challenge: bytes(o.challenge) };
    return {
      ...o,
      challenge: bytes(o.challenge),
      user: { ...personal.user, id: bytes(personal.user.id) },
      excludeCredentials: (personal.excludeCredentials || []).map((c) => ({
        ...c,
        id: bytes(c.id),
      })),
    };
  };
  const send = (form, credential) => {
    form.elements.namedItem('webauthn_response').value = JSON.stringify(
      json(credential)
    );
    const name = form.elements.namedItem('nickname');
    if (name) {
      name.value = clean(name.value);
      // An empty name is no name: a disabled field is not sent.
      name.disabled = !name.value;
    }
    form.requestSubmit();
  };
  const get = document.querySelector('form[data-passkey=get]');
  // A passkey offered in the identifier field's autofill (conditional mediation), where it has one.
  const offer = async () => {
    if (!get || !document.querySelector('input[autocomplete~=webauthn]'))
      return;
    if (!(await PKC.isConditionalMediationAvailable?.())) return;
    conditional = new AbortController();
    try {
      const credential = await cred.get({
        mediation: 'conditional',
        publicKey: optionsOf(get),
        signal: conditional.signal,
      });
      if (credential) send(get, credential);
    } catch {
      // Stopped for the button, or refused: the page stays.
    }
  };
  for (const form of forms) {
    const button = form.querySelector('[data-passkey-start]');
    const show = (state) => {
      for (const el of form.querySelectorAll('[data-passkey-state]')) {
        el.hidden = el.dataset.passkeyState != state;
      }
    };
    // No personal data, no passkey to create: say so, and leave the page's other way.
    if (form.dataset.passkey == 'create')
      void ready.then(() => personal?.user || show('failed'));
    // Enter in the name field submits a form with no response yet: it presses the button instead.
    form.addEventListener(
      'submit',
      (event) => {
        if (form.elements.namedItem('webauthn_response').value) return;
        event.preventDefault();
        event.stopImmediatePropagation();
        if (!button.disabled) button.click();
      },
      true
    );
    button.addEventListener('click', async () => {
      conditional?.abort();
      show('waiting');
      const started = Date.now();
      let timeout = 300000;
      try {
        const publicKey = optionsOf(form);
        timeout = publicKey.timeout || timeout;
        const signal = AbortSignal.timeout(timeout);
        const credential = await (form.dataset.passkey == 'get'
          ? cred.get({ publicKey, signal })
          : cred.create({ publicKey, signal }));
        show();
        send(form, credential);
      } catch (error) {
        const name = error?.name;
        const late = Date.now() - started >= timeout - 2000;
        show(
          name == 'TimeoutError' || (name == 'NotAllowedError' && late)
            ? 'timeout'
            : name == 'NotAllowedError' || name == 'AbortError'
              ? 'cancelled'
              : 'failed'
        );
        void offer();
      }
    });
  }
  void offer();
})();
