// Draws the whole page, as a client-rendered app does: without JavaScript there is nothing.
const root = document.getElementById('root');
if (root) {
  const heading = document.createElement('h1');
  heading.textContent = 'Sign in';
  root.append(heading);
}
