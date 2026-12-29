import FingerprintIQ from '@fingerprintiq/js';

// Your public key goes here. With a test key, the page lets you choose who sends the form.
const PUBLIC_KEY = 'fiq_test_person';

const form = document.querySelector('form')!;
const button = form.querySelector('button')!;
const status = form.querySelector('[role=status]')!;

let fiq = identifyAs(PUBLIC_KEY);

function identifyAs(apiKey: string) {
  const client = new FingerprintIQ({ apiKey, endpoint: '/visit' });
  client.prepare(); // reads the slow signals while they type, and sends nothing
  return client;
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  button.disabled = true;
  status.textContent = '';

  // This may fail. Send the form anyway, and the server asks for proof.
  const visitor = await fiq.identify({ complete: true }).catch(() => null);
  try {
    const response = await fetch('/api/signup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: new FormData(form).get('email'), requestId: visitor?.requestId }),
    });
    const answer: { message: string } = await response.json();
    status.textContent = answer.message;
  } catch {
    status.textContent = 'That did not work. Please try again.';
  }
  button.disabled = false;
});

// Only for the test keys. With your own key you can delete this, and the <nav> in index.html.
const visitors = document.querySelector('nav')!;
visitors.hidden = !PUBLIC_KEY.startsWith('fiq_test_');
visitors.addEventListener('click', (event) => {
  const chosen = (event.target as Element).closest('button');
  if (!chosen) return;
  for (const each of visitors.querySelectorAll('button')) each.ariaPressed = String(each === chosen);
  status.textContent = '';
  fiq = identifyAs(chosen.value);
});
