// The profile page's script: see scripts.ts. Shipped as written, so kept small.
(() => {
  const form = document.querySelector('form[data-profile]');
  if (!form) return;
  const fields = form.querySelectorAll('[data-profile-field]');
  let known;
  // The answer sign-in.js, which runs next, sends as JSON. A blank field empties its value only
  // once this page showed the values: until then, or when they could not be read, it is left out.
  form.dataset.answer = '';
  form.qauthAnswer = () => {
    const values = {};
    for (const el of fields) {
      if (known || el.value.trim()) values[el.dataset.profileField] = el.value;
    }
    const { type, csrf } = Object.fromEntries(new FormData(form));
    return { type, csrf, values };
  };
  // The values known of the fields: the personal data sign-in.js reads.
  addEventListener('DOMContentLoaded', async () => {
    known = (await window.qauthPersonal)?.values;
    for (const el of known ? fields : []) {
      const value = known[el.dataset.profileField];
      if (typeof value == 'string') el.value ||= value;
    }
  });
})();
