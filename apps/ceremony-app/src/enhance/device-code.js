// The device code page's script: see scripts.ts. Shipped as written, so kept small.
(() => {
  const field = document.querySelector('[data-device-code]');
  if (!field) return;
  const half = field.dataset.deviceCode / 2;
  const letters = (text) => text.replace(/[ -]/g, '');
  // In two groups of capitals, as the device shows it. Anything that is no code, such as a digit
  // or a letter too many, stays as it was typed: the field's own rules say what is wrong.
  const group = () => {
    const code = letters(field.value).toUpperCase();
    if (!/^[A-Z]*$/.test(code) || code.length > 2 * half) return;
    const shown =
      code.length > half ? `${code.slice(0, half)}-${code.slice(half)}` : code;
    if (shown == field.value) return;
    const before = letters(field.value.slice(0, field.selectionStart)).length;
    field.value = shown;
    // Only where the person is typing: setting it would take the focus elsewhere in some browsers.
    if (document.activeElement != field) return;
    const caret = before > half ? before + 1 : before;
    field.setSelectionRange(caret, caret);
  };
  // An input method's text is left alone until it is done, as many phone keyboards compose all text.
  field.addEventListener('input', (event) => event.isComposing || group());
  field.addEventListener('compositionend', group);
  group();
})();
