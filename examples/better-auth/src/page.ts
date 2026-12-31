import { createAuthClient } from 'better-auth/client';
import { emailOTPClient } from 'better-auth/client/plugins';
import FingerprintIQ from '@fingerprintiq/js';

// Your public key goes here. With a test key, the page lets you choose who signs up.
const PUBLIC_KEY = 'fiq_test_person';

const authClient = createAuthClient({ plugins: [emailOTPClient()] });
const [signup, code] = document.querySelectorAll('form');
const status = document.querySelector('[role=status]')!;

let fiq = identifyAs(PUBLIC_KEY);
let email = '';

function identifyAs(apiKey: string) {
  const client = new FingerprintIQ({ apiKey, endpoint: '/visit' });
  client.prepare(); // reads the slow signals while they type, and sends nothing
  return client;
}

/** Runs `work` once when the form is sent, and shows what it says. */
function onSend(form: HTMLFormElement, work: (data: FormData) => Promise<string>) {
  const button = form.querySelector('button')!;
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    button.disabled = true;
    status.textContent = '';
    status.textContent = await work(new FormData(form)).catch(() => 'That did not work. Please try again.');
    button.disabled = false;
  });
}

onSend(signup, async (data) => {
  email = String(data.get('email'));
  // This may fail. Send the form anyway, and a code by email is the proof.
  const visitor = await fiq.identify({ complete: true }).catch(() => null);
  const { error } = await authClient.signUp.email(
    { name: email.split('@')[0], email, password: String(data.get('password')) },
    { headers: { 'x-fingerprintiq-request-id': visitor?.requestId ?? '' } },
  );
  return error ? error.message ?? 'We could not create this account.' : startTrial();
});

onSend(code, async (data) => {
  const { error } = await authClient.emailOtp.verifyEmail({ email, otp: String(data.get('code')) });
  return error ? error.message ?? 'That code is not right.' : startTrial();
});

async function startTrial() {
  const response = await fetch('/api/trial', { method: 'POST' });
  const answer: { message?: string; error?: string; needsCode?: boolean } = await response.json();
  show(answer.needsCode ? code : signup);
  if (!answer.needsCode) return answer.message ?? answer.error ?? '';
  await authClient.emailOtp.sendVerificationOtp({ email, type: 'email-verification' });
  return `We sent a code to ${email}.`;
}

function show(form: HTMLFormElement) {
  for (const each of [signup, code]) each.hidden = each !== form;
  code.reset();
}

// Only for the test keys. With your own key you can delete this, and the <nav> in index.html.
const visitors = document.querySelector('nav')!;
visitors.hidden = !PUBLIC_KEY.startsWith('fiq_test_');
visitors.addEventListener('click', (event) => {
  const chosen = (event.target as Element).closest('button');
  if (!chosen) return;
  for (const each of visitors.querySelectorAll('button')) each.ariaPressed = String(each === chosen);
  status.textContent = '';
  fiq = identifyAs(chosen.value);
  show(signup);
  fillIn();
});

/** An address that nobody has used yet. */
function fillIn() {
  signup.querySelector<HTMLInputElement>('[name=email]')!.value = `ada-${Date.now().toString(36)}@example.com`;
  signup.querySelector<HTMLInputElement>('[name=password]')!.value = 'correct horse battery';
}
if (!visitors.hidden) fillIn();
