// Versleutelt een lokale JSON-lijst naar data.enc.json (zelfde formaat als de site).
// Gebruik:  node tools/encrypt.mjs seed.json data.enc.json
// Het wachtwoord wordt in de terminal gevraagd (of via de omgevingsvariabele ADR_PASSWORD).
import { readFile, writeFile } from 'node:fs/promises';
import { webcrypto as crypto } from 'node:crypto';
import readline from 'node:readline';

const ITER = 600000;
const [, , inFile = 'seed.json', outFile = 'data.enc.json'] = process.argv;

function askHidden(question) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    let muted = false;
    rl._writeToOutput = (s) => { if (!muted || s.includes('\n')) process.stdout.write(muted ? '\n' : s); };
    rl.question(question, (answer) => { rl.close(); resolve(answer); });
    muted = true;
  });
}

async function getPassword() {
  if (process.env.ADR_PASSWORD) return process.env.ADR_PASSWORD;
  const a = await askHidden('Kies een wachtwoord: ');
  const b = await askHidden('Herhaal het wachtwoord: ');
  if (a !== b) throw new Error('Wachtwoorden zijn niet gelijk.');
  if (a.length < 8) throw new Error('Gebruik minstens 8 tekens.');
  return a;
}

const b64 = (u8) => Buffer.from(u8).toString('base64');

const data = JSON.parse(await readFile(inFile, 'utf8'));
for (const e of data.entries) {
  e.id ??= crypto.randomUUID();
  e.notitie ??= '';
}
const password = await getPassword();
const salt = crypto.getRandomValues(new Uint8Array(16));
const iv = crypto.getRandomValues(new Uint8Array(12));
const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
const key = await crypto.subtle.deriveKey(
  { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITER },
  base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key,
  new TextEncoder().encode(JSON.stringify({ entries: data.entries }))));

const out = { v: 1, kdf: 'PBKDF2-SHA256', iter: ITER, salt: b64(salt), iv: b64(iv), ct: b64(ct) };
await writeFile(outFile, JSON.stringify(out, null, 1) + '\n');
console.log(`${data.entries.length} adressen versleuteld naar ${outFile}`);
