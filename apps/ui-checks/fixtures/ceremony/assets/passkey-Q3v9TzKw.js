// The passkey page's script: with JavaScript on, it says so and offers the button, which would
// call navigator.credentials.get() on a real page. A passkey needs JavaScript (ADR-019 Decision 5).
const status = document.getElementById('status');
const start = document.getElementById('start');
if (status && start) {
  status.textContent = 'JavaScript is on.';
  start.hidden = false;
}
