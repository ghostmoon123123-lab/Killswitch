#!/usr/bin/env node
// Generates the two server secrets: the owner password hash and the TOTP secret.
//
//   node tools/make-secrets.mjs              # generate a strong random owner password
//   node tools/make-secrets.mjs --password   # type your own instead (min 16 chars, hidden input)
//   node tools/make-secrets.mjs --dev-vars   # also write .dev.vars for `wrangler dev` (local testing only)
//
// Nothing is sent anywhere. Paste the values into `npx wrangler secret put ...`.

import { webcrypto as crypto } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import readline from 'node:readline';

// Workers' PBKDF2 tops out at 100k iterations and the free plan allows ~10 ms of
// CPU per request, so the hash is kept cheap. That is fine because the default
// password is ~130 random bits (nothing to brute-force) and it sits behind TOTP.
const ITERATIONS = 10000;
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const args = new Set(process.argv.slice(2));

function randomBase32(n) {
  // 32 divides 256, so `b & 31` is unbiased.
  return Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => B32[b & 31]).join('');
}

const hex = (bytes) => Buffer.from(bytes).toString('hex');

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITERATIONS }, base, 256);
  return `pbkdf2-sha256$${ITERATIONS}$${hex(salt)}$${hex(new Uint8Array(bits))}`;
}

function askHidden(prompt) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    rl.stdoutMuted = true;
    rl._writeToOutput = (s) => {
      if (!rl.stdoutMuted || s.includes(prompt)) rl.output.write(s);
    };
    rl.question(prompt, (answer) => {
      rl.close();
      process.stdout.write('\n');
      resolve(answer);
    });
  });
}

let password;
if (args.has('--password')) {
  password = await askHidden('Owner password (min 16 characters): ');
  const again = await askHidden('Repeat: ');
  if (password !== again) {
    console.error('Passwords do not match.');
    process.exit(1);
  }
  if (password.length < 16) {
    console.error('Too short. Use at least 16 characters (or omit --password to generate one).');
    process.exit(1);
  }
} else {
  password = randomBase32(25).match(/.{5}/g).join('-');
}

const passwordHash = await hashPassword(password);
const totpSecret = randomBase32(32); // 160 bits, the RFC 4226 recommended size
const otpauth = `otpauth://totp/Killswitch:owner?secret=${totpSecret}&issuer=Killswitch&algorithm=SHA1&digits=6&period=30`;

console.log(`
================================================================
 Killswitch server secrets. Shown once, so save them now.
================================================================

1) OWNER PASSWORD (save it in your password manager; you type it on the phone page)
${args.has('--password') ? '   (the one you just typed)' : `   ${password}`}

2) TOTP SETUP KEY (add it to an authenticator app: "enter a setup key" / manual entry,
   time-based, 6 digits, 30 seconds)
   ${totpSecret}

   or as a link/QR payload:
   ${otpauth}
   (QR in the terminal, if you have qrencode: qrencode -t ansiutf8 '<link above>')

3) Store both on Cloudflare (run inside server/ and paste each value when asked):

   npx wrangler secret put OWNER_PASSWORD_HASH
     -> ${passwordHash}

   npx wrangler secret put TOTP_SECRET
     -> ${totpSecret}

Keep a copy of the TOTP setup key somewhere you can reach WITHOUT your phone
(for example the password manager), in case the phone is stolen with the laptop.
`);

if (args.has('--dev-vars')) {
  writeFileSync('.dev.vars', `OWNER_PASSWORD_HASH="${passwordHash}"\nTOTP_SECRET="${totpSecret}"\n`, { mode: 0o600 });
  console.log('Wrote .dev.vars for local `wrangler dev` (git-ignored). Do not reuse these values in production.\n');
}
