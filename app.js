'use strict';
// Adressenlijst — statische site. De lijst staat versleuteld in data.enc.json
// (PBKDF2-SHA256 + AES-GCM-256) en wordt in de browser ontsleuteld.
// Wijzigingen worden via de GitHub API teruggeschreven naar de repo.

const FILE = 'data.enc.json';
const LS = { key: 'adr.key', legacyToken: 'adr.token', repo: 'adr.repo', rit: 'adr.rit' };
const ITER = 600000;

const $ = (s) => document.querySelector(s);
const enc = new TextEncoder();
const dec = new TextDecoder();

// token: GitHub-token, versleuteld mee bewaard in de lijst zelf
const state = { file: null, key: null, entries: [], plaatsen: {}, ritten: [], token: '', tokenInvalid: false, editingId: null };

/* ---------- base64 ---------- */
function toB64(u8) {
  let s = '';
  for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000));
  return btoa(s);
}
function fromB64(s) {
  const bin = atob(s.replace(/\s/g, ''));
  const u8 = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
  return u8;
}

/* ---------- crypto ---------- */
async function deriveKey(password, saltB64, iter) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: fromB64(saltB64), iterations: iter },
    base, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}
// Inhoud: { entries: [{id,naam,adres,personen:[{naam,nummer?,dag?,maand?,jaar?}],
//           telefoons/verjaardagen: afgeleid uit personen, voor oudere app-versies}],
//           plaatsen?: {home,work}, ritten?: [...], token?: "..." }
// Velden die deze site niet kent, blijven bij opslaan ongemoeid (de Android-app gebruikt hetzelfde bestand).
async function decryptPayload(file, key) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(file.iv) }, key, fromB64(file.ct));
  const p = JSON.parse(dec.decode(pt));
  return { ...p, entries: p.entries || [], token: p.token || '' };
}
async function encryptPayload(payload, key, saltB64, iter) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(payload))));
  return { v: 1, kdf: 'PBKDF2-SHA256', iter, salt: saltB64, iv: toB64(iv), ct: toB64(ct) };
}
function applyPayload(p) {
  state.entries = p.entries;
  state.plaatsen = p.plaatsen || {};
  state.ritten = p.ritten || [];
  state.token = p.token || localStorage.getItem(LS.legacyToken) || '';
}
async function rememberKey(key, salt) {
  const raw = new Uint8Array(await crypto.subtle.exportKey('raw', key));
  localStorage.setItem(LS.key, JSON.stringify({ salt, raw: toB64(raw) }));
}
async function loadRememberedKey(salt) {
  try {
    const s = JSON.parse(localStorage.getItem(LS.key) || 'null');
    if (!s || s.salt !== salt) return null;
    return await crypto.subtle.importKey('raw', fromB64(s.raw), 'AES-GCM', true, ['encrypt', 'decrypt']);
  } catch { return null; }
}

/* ---------- GitHub ---------- */
function repoName() {
  const saved = localStorage.getItem(LS.repo);
  if (saved) return saved;
  const m = location.hostname.match(/^([^.]+)\.github\.io$/i);
  const first = location.pathname.split('/').filter(Boolean)[0];
  return m && first ? `${m[1]}/${first}` : '';
}
const token = () => state.token;

async function gh(path, opts = {}) {
  const res = await fetch(`https://api.github.com/repos/${repoName()}/contents/${path}`, {
    ...opts,
    cache: 'no-store',
    headers: { Accept: 'application/vnd.github+json', Authorization: `Bearer ${token()}`, ...(opts.headers || {}) },
  });
  if (!res.ok) {
    if (res.status === 401) state.tokenInvalid = true;
    const msg = res.status === 401 ? 'GitHub-token ongeldig of verlopen. Plak een nieuw token bij ⚙ Instellingen.'
      : res.status === 403 ? 'Token heeft geen schrijfrechten op deze repo.'
      : res.status === 404 ? `Repo of bestand niet gevonden (${repoName()}), of het token heeft geen toegang.`
      : res.status === 409 || res.status === 422 ? 'Het bestand is intussen gewijzigd. Probeer opnieuw.'
      : `GitHub-fout ${res.status}.`;
    const err = new Error(msg); err.status = res.status; throw err;
  }
  return res.json();
}
async function fetchRemote() {
  const j = await gh(FILE);
  return { file: JSON.parse(dec.decode(fromB64(j.content))), sha: j.sha };
}

async function loadFile() {
  const res = await fetch(`${FILE}?t=${Date.now()}`, { cache: 'no-store' });
  if (!res.ok) throw new Error('Kon de adressenlijst niet laden.');
  return res.json();
}

// GitHub Pages kan enkele minuten achterlopen: haal na ontgrendelen de nieuwste versie via de API.
async function refreshFromApi() {
  if (!token() || !repoName()) return;
  try {
    const { file } = await fetchRemote();
    if (file.ct === state.file.ct) return;
    if (file.salt !== state.file.salt) return; // wachtwoord elders gewijzigd: volgende keer opnieuw ontgrendelen
    applyPayload(await decryptPayload(file, state.key));
    state.file = file;
    render();
  } catch (e) { console.warn('Verversen via API mislukt', e); }
}

// Haalt de nieuwste versie op, past de wijziging toe en schrijft terug.
// opts.newKey: nieuw wachtwoord; opts.newToken: nieuw GitHub-token om mee te bewaren.
async function persist(mutate, message, opts = {}) {
  if (!repoName()) {
    openSettings('Vul de repo in (gebruiker/repo).');
    throw new Error('Repo onbekend.');
  }
  if (!opts.newToken && !token()) {
    openSettings('Nog geen GitHub-token ingesteld. Plak het hier één keer; daarna volstaat het wachtwoord op elk toestel.');
    throw new Error('Nog geen GitHub-token ingesteld.');
  }
  const prevToken = state.token;
  if (opts.newToken) state.token = opts.newToken;
  let lastErr;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const { file, sha } = await fetchRemote();
      const remote = await decryptPayload(file, state.key);
      // mutate(entries, payload) mag ook andere velden van de payload aanpassen (bv. plaatsen)
      const entries = mutate(remote.entries, remote);
      const payload = { ...remote, entries, token: opts.newToken || remote.token || state.token };
      const target = opts.newKey || { key: state.key, salt: file.salt, iter: file.iter };
      const out = await encryptPayload(payload, target.key, target.salt, target.iter);
      await gh(FILE, {
        method: 'PUT',
        body: JSON.stringify({ message, sha, content: btoa(JSON.stringify(out, null, 1) + '\n') }),
      });
      state.file = out;
      state.entries = payload.entries;
      state.plaatsen = payload.plaatsen || {};
      state.ritten = payload.ritten || [];
      state.token = payload.token;
      state.tokenInvalid = false;
      localStorage.removeItem(LS.legacyToken);
      if (opts.newKey) {
        state.key = opts.newKey.key;
        if (localStorage.getItem(LS.key)) await rememberKey(opts.newKey.key, opts.newKey.salt);
      }
      render();
      return;
    } catch (e) {
      lastErr = e;
      if (e.status !== 409 && e.status !== 422) break;
    }
  }
  state.token = prevToken;
  throw lastErr;
}

/* ---------- fuzzy search ---------- */
const norm = (s) => s.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase();
const words = (s) => norm(s).split(/[^a-z0-9]+/).filter(Boolean);

function editDistance(a, b, max) {
  // Optimal string alignment (Damerau-Levenshtein met aangrenzende verwisseling)
  if (Math.abs(a.length - b.length) > max) return max + 1;
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    let rowMin = Infinity;
    for (let j = 1; j <= b.length; j++) {
      const c = a[i - 1] === b[j - 1] ? 0 : 1;
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + c);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
      rowMin = Math.min(rowMin, d[i][j]);
    }
    if (rowMin > max) return max + 1;
  }
  return d[a.length][b.length];
}
function isSubsequence(q, w) {
  let i = 0;
  for (const ch of w) if (ch === q[i]) i++;
  return i === q.length;
}
// Score van één zoekwoord tegen één woord (0 = geen match)
function tokenScore(q, w) {
  if (w.startsWith(q)) return 100 - Math.min(20, w.length - q.length);
  if (w.includes(q)) return 70;
  if (q.length >= 3) {
    const max = q.length >= 7 ? 2 : 1;
    const dPrefix = editDistance(q, w.slice(0, q.length), max);
    const dWhole = editDistance(q, w, max);
    const d = Math.min(dPrefix, dWhole);
    if (d <= max) return 60 - d * 15;
    if (q.length >= 3 && isSubsequence(q, w)) return 25;
  }
  return 0;
}
function search(entries, query) {
  const qs = words(query);
  if (!qs.length) return entries.map((e) => ({ e, score: 0 }));
  const out = [];
  for (const e of entries) {
    const nameW = words([e.naam, ...personenOf(e).map((p) => p.naam)].join(' ')), addrW = words(e.adres);
    let total = 0;
    for (const q of qs) {
      let best = 0;
      for (const w of nameW) best = Math.max(best, tokenScore(q, w));
      for (const w of addrW) best = Math.max(best, tokenScore(q, w) * 0.6);
      if (!best) { total = 0; break; }
      total += best;
    }
    if (total) out.push({ e, score: total });
  }
  return out.sort((a, b) => b.score - a.score || naamVan(a.e).localeCompare(naamVan(b.e), 'nl'));
}

/* ---------- Google Maps ---------- */
function mapsQuery(adres) {
  let q = adres.replace(/[,\s]+bus\s*\w+/i, '').trim();
  if (/\b\d{4}\b/.test(q) && !/belgi|nederland|netherlands|holland|france|frankrijk|deutschland|duitsland|germany|luxemb|kingdom|koninkrijk|\buk\b/i.test(q)) q += ', België';
  return q;
}
function mapsUrl(adres) {
  return `https://www.google.com/maps/dir/?api=1&destination=${encodeURIComponent(mapsQuery(adres))}`;
}

/* ---------- render ---------- */
const PIN = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2a7 7 0 0 1 7 7c0 5.25-7 13-7 13S5 14.25 5 9a7 7 0 0 1 7-7zm0 4.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5z"/></svg>';

function el(tag, attrs = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'html') n.innerHTML = v; else if (k.startsWith('on')) n.addEventListener(k.slice(2), v); else n.setAttribute(k, v);
  }
  for (const k of kids) n.append(k);
  return n;
}

function render() {
  const query = $('#q').value;
  const sorted = [...state.entries].sort((a, b) => naamVan(a).localeCompare(naamVan(b), 'nl'));
  const results = search(sorted, query);
  const list = $('#list');
  list.replaceChildren(...results.map(({ e }) => {
    const link = el('a', { class: 'item-addr', href: mapsUrl(e.adres), target: '_blank', rel: 'noopener', title: 'Navigeer met Google Maps' });
    link.innerHTML = PIN;
    link.append(el('span', {}, e.adres));
    const people = personenOf(e);
    let main;
    if (isSolo(e, people)) { // één persoon met dezelfde naam: die persoon is de kop van de kaart
      main = el('div', { class: 'item-main' }, personRow(people[0], true), link);
    } else {
      main = el('div', { class: 'item-main' }, el('p', { class: 'item-name' }, naamVan(e)), link);
      if (people.length) main.append(el('div', { class: 'people' }, ...people.map((p) => personRow(p, false))));
    }
    return el('li', { class: 'item' }, main,
      el('button', { class: 'edit-btn', title: 'Wijzig', 'aria-label': `Wijzig ${naamVan(e)}`, onclick: () => openEdit(e) }, '✎'));
  }));
  $('#empty').hidden = results.length > 0;
  renderPlaces();
  renderUpcoming(query);
}

/* ---------- personen ---------- */
// Per adres een lijst personen { naam, nummer?, dag?, maand?, jaar? }. Oudere data heeft nog
// losse telefoons[] en verjaardagen[]: die worden gekoppeld op (voor)naam.
const fold = (x) => (x || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim();
const firstWord = (x) => fold(x).split(/\s+/)[0] || '';
function derivePersonen(e) {
  const ps = (e.telefoons || []).filter((t) => t.nummer)
    .map((t) => ({ naam: (t.naam || '').trim() || 'Gsm', nummer: normPhone(t.nummer) }));
  for (const v of (e.verjaardagen || []).filter(validBday)) {
    const vn = (v.naam || '').trim() || e.naam;
    const keys = [fold(vn), firstWord(vn)];
    const p = ps.find((x) => x.dag == null && [fold(x.naam), firstWord(x.naam)].some((k) => k && keys.includes(k)));
    const b = { dag: v.dag, maand: v.maand, ...(v.jaar ? { jaar: v.jaar } : {}) };
    if (p) Object.assign(p, b); else ps.push({ naam: vn, ...b });
  }
  return ps;
}
// Naam om te tonen: de naam van het adres, anders de namen van de personen, anders het adres zelf.
const naamVan = (e) => (e.naam || '').trim() || personenOf(e).map((p) => p.naam).filter(Boolean).join(', ') || e.adres || '';
const personenOf = (e) => (Array.isArray(e.personen) ? e.personen : derivePersonen(e));
// Zet personen op een entry en leidt telefoons/verjaardagen af (voor oudere app-versies).
function withPersonen(e, personen) {
  return {
    ...e, personen,
    telefoons: personen.filter((p) => p.nummer).map((p) => ({ naam: p.naam, nummer: p.nummer })),
    verjaardagen: personen.filter(validBday).map((p) => ({ naam: p.naam, dag: p.dag, maand: p.maand, ...(p.jaar ? { jaar: p.jaar } : {}) })),
  };
}

const PHONE_SVG = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6.6 10.8a15.1 15.1 0 0 0 6.6 6.6l2.2-2.2a1 1 0 0 1 1-.25 11.4 11.4 0 0 0 3.6.57 1 1 0 0 1 1 1V20a1 1 0 0 1-1 1A17 17 0 0 1 3 4a1 1 0 0 1 1-1h3.5a1 1 0 0 1 1 1c0 1.25.2 2.45.57 3.57a1 1 0 0 1-.25 1z"/></svg>';
const initialen = (naam) => naam.trim().split(/\s+/).slice(0, 2).map((w) => w[0] || '').join('').toUpperCase();
// Eén persoon wiens naam die van het adres is (of begint met die naam): niet twee keer tonen.
function isSolo(e, people) {
  if (people.length !== 1) return false;
  const n = fold(e.naam), p = people[0].naam;
  return !n || n === fold(p) || n === firstWord(p);
}
// Contactrij: initialen, naam, verjaardag (zonder leeftijd) en rechts een belknop.
function personRow(p, isHead) {
  const info = el('div', { class: 'prow-info' }, el('p', { class: isHead ? 'item-name' : 'prow-name' }, p.naam));
  if (validBday(p)) {
    const nb = nextBirthday(p);
    info.append(nb.days === 0
      ? el('p', { class: 'prow-sub today' }, '🎉 Vandaag jarig')
      : el('p', { class: 'prow-sub' }, `🎂 ${p.dag} ${MAANDEN_KORT[p.maand - 1]}${p.jaar ? ' ' + p.jaar : ''}`));
  }
  const row = el('div', { class: 'prow' + (isHead ? ' head' : '') }, el('span', { class: 'avatar', 'aria-hidden': 'true' }, initialen(p.naam)), info);
  if (p.nummer) {
    const issue = phoneIssue(p.nummer);
    const btn = el('button', { type: 'button', class: 'call-btn' + (issue ? ' warn' : ''),
      title: `${p.naam} bellen of WhatsApp${issue ? ' (⚠ ' + issue + ')' : ''}`, 'aria-label': `${p.naam} bellen of WhatsApp`, onclick: () => callNumber(p) });
    btn.innerHTML = PHONE_SVG;
    row.append(btn);
  }
  return row;
}

/* ---------- verjaardagen ---------- */
// Per persoon { naam, dag, maand, jaar? }: zonder jaar = enkel de verjaardag, met jaar = geboortedatum.
const MAANDEN = ['januari', 'februari', 'maart', 'april', 'mei', 'juni', 'juli', 'augustus', 'september', 'oktober', 'november', 'december'];
const MAANDEN_KORT = ['jan', 'feb', 'mrt', 'apr', 'mei', 'jun', 'jul', 'aug', 'sep', 'okt', 'nov', 'dec'];
const isLeap = (y) => (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
const daysInMonth = (m, y) => new Date(y ?? 2000, m, 0).getDate(); // zonder jaar: 29 februari toegestaan
const validBday = (v) => v && v.dag >= 1 && v.maand >= 1 && v.maand <= 12 && v.dag <= daysInMonth(v.maand, v.jaar);
const validBdays = (e) => personenOf(e).filter(validBday);
const bdayText = (v) => `${v.dag} ${MAANDEN[v.maand - 1]}${v.jaar ? ' ' + v.jaar : ''}`;

function nextBirthday(v, now = new Date()) {
  const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  const on = (y) => new Date(y, v.maand - 1, v.maand === 2 && v.dag === 29 && !isLeap(y) ? 28 : v.dag);
  let d = on(today.getFullYear());
  if (d < today) d = on(today.getFullYear() + 1);
  return { date: d, days: Math.round((d - today) / 86400000), age: v.jaar ? d.getFullYear() - v.jaar : null };
}

function renderUpcoming(query) {
  const box = $('#upcoming');
  const soon = [];
  for (const e of state.entries) {
    for (const v of validBdays(e)) { // v = persoon met verjaardag
      const nb = nextBirthday(v);
      if (nb.days <= 14) soon.push({ e, v, ...nb });
    }
  }
  soon.sort((a, b) => a.days - b.days || (a.v.naam || a.e.naam).localeCompare(b.v.naam || b.e.naam, 'nl'));
  box.hidden = !soon.length || !!query.trim();
  const when = (s) => s.days === 0 ? 'Vandaag' : s.days === 1 ? 'Morgen'
    : s.date.toLocaleDateString('nl-BE', { weekday: 'short', day: 'numeric', month: 'short' });
  $('#upcomingList').replaceChildren(...soon.map((s) => el('button', {
    type: 'button', class: 'up-chip' + (s.days === 0 ? ' today' : ''), title: `Toon ${s.e.naam}`,
    onclick: () => { $('#q').value = s.v.naam || s.e.naam; render(); },
  }, el('small', {}, when(s)), el('span', {}, `${s.days === 0 ? '🎉' : '🎂'} ${s.v.naam || s.e.naam}${s.age ? ` (${s.days === 0 ? '' : 'wordt '}${s.age})` : ''}`))));
}

// Eén formaat voor alle nummers: geen spaties, 0032… → +32…, Belgisch 0… → +32…
function normPhone(n) {
  let s = String(n || '').trim().replace(/(?!^\+)[^\d]/g, '');
  if (s.startsWith('00')) s = '+' + s.slice(2);
  else if (s.startsWith('0')) s = '+32' + s.slice(1);
  if (s.startsWith('+320')) s = '+32' + s.slice(4); // +32 (0)499… → +32499…
  return s;
}

// Controleert het aantal cijfers na de landcode. Geeft '' of een waarschuwing terug.
const PHONE_LEN = { '32': (rest) => (rest.startsWith('4') ? 9 : 8), '31': () => 9, '33': () => 9, '49': null, '44': () => 10, '352': null };
function phoneIssue(n) {
  const s = normPhone(n);
  if (!s) return '';
  if (!s.startsWith('+')) return 'landcode ontbreekt';
  const digits = s.slice(1);
  const cc = Object.keys(PHONE_LEN).sort((a, b) => b.length - a.length).find((c) => digits.startsWith(c));
  const rule = cc && PHONE_LEN[cc];
  if (rule) {
    const rest = digits.slice(cc.length);
    const want = rule(rest);
    const diff = rest.length - want;
    if (diff) return `${Math.abs(diff)} cijfer${Math.abs(diff) > 1 ? 's' : ''} te ${diff > 0 ? 'veel' : 'weinig'}`;
    return '';
  }
  if (digits.length < 8) return 'te weinig cijfers';
  if (digits.length > 15) return 'te veel cijfers';
  return '';
}

// Tik op een nummer: kies tussen bellen en WhatsApp.
function callNumber(t) {
  const nr = normPhone(t.nummer);
  $('#contactTitle').textContent = t.naam || nr;
  $('#contactNr').textContent = t.naam ? nr : '';
  const issue = phoneIssue(t.nummer);
  $('#contactWarn').textContent = issue ? '⚠ ' + issue + ': kijk het nummer na met ✎.' : '';
  $('#contactCall').href = 'tel:' + nr;
  $('#contactWa').href = 'https://wa.me/' + nr.replace(/\D/g, '');
  $('#contactDlg').showModal();
}

function renderPlaces() {
  for (const k of ['home', 'work']) {
    const b = $(`#${k}Btn`);
    const a = state.plaatsen[k];
    b.classList.toggle('unset', !a);
    b.title = a ? `Navigeer naar ${a}` : 'Nog niet ingesteld';
  }
}

function toast(msg) {
  const t = $('#toast');
  t.textContent = msg; t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { t.hidden = true; }, 2600);
}

/* ---------- adres-suggesties (Photon / OpenStreetMap, geen sleutel nodig) ---------- */
const ac = { timer: null, ctrl: null, items: [], active: -1 };

function formatPlace(p, typedNumber) {
  const nr = p.housenumber || (p.type === 'street' && typedNumber) || '';
  const street = p.street || (p.type === 'street' ? p.name : '') || '';
  const addr = street ? `${street}${nr ? ' ' + nr : ''}` : '';
  const poi = p.name && p.name !== street && p.type === 'house' ? p.name : '';
  const line1 = [poi, addr].filter(Boolean).join(', ') || p.name || '';
  const line2 = [p.postcode, p.city || p.town || p.village || p.district].filter(Boolean).join(' ');
  let s = [line1, line2].filter(Boolean).join(', ');
  if (p.countrycode && p.countrycode !== 'BE') s += `, ${p.country}`;
  return s;
}

function acClose() {
  if (!ac.ul) return;
  ac.ul.hidden = true; ac.ul.replaceChildren();
  ac.items = []; ac.active = -1;
  ac.ta.setAttribute('aria-expanded', 'false');
}

function acShow() {
  const list = ac.ul;
  if (!ac.items.length && !ac.loading) return acClose();
  list.replaceChildren(...ac.items.map((it, i) => {
    const li = el('li', { role: 'option', 'aria-selected': String(i === ac.active) }, it.main);
    if (it.sub) li.append(el('small', {}, it.sub));
    li.addEventListener('mousedown', (e) => { e.preventDefault(); acPick(i); });
    return li;
  }), el('li', { class: 'ac-note', 'aria-hidden': 'true' },
    ac.loading ? (ac.items.length ? 'Meer zoeken…' : 'Zoeken… (Enter = gebruik zoals getypt, Google Maps zoekt het zelf)')
      : ac.items.length ? 'Suggesties via Vlaamse overheid en OpenStreetMap' : 'Geen suggesties. Enter = gebruik zoals getypt.'));
  list.hidden = false;
  ac.ta.setAttribute('aria-expanded', 'true');
  list.children[ac.active]?.scrollIntoView({ block: 'nearest' });
}

function acPick(i) {
  const ta = ac.ta;
  ta.value = ac.items[i].value;
  acClose();
  ta.focus();
  ta.setSelectionRange(ta.value.length, ta.value.length);
}

// Twee bronnen tegelijk: de adresdienst van de Vlaamse overheid (snel, officiële namen, enkel Vlaanderen)
// en Photon/OpenStreetMap (overal, ook afkortingen en buitenland, maar soms traag).
const photonCache = new Map();
async function acFetch(q) {
  ac.ctrl?.abort();
  ac.ctrl = new AbortController();
  const sig = ac.ctrl.signal;
  const target = ac.ta;
  const visible = () => !sig.aborted && ac.ta === target && document.activeElement === target;
  ac.items = []; ac.active = -1; ac.loading = true;
  if (visible()) acShow();
  const add = (values) => {
    if (sig.aborted) return;
    const seen = new Set(ac.items.map((i) => norm(i.value)));
    for (const value of values) {
      if (!value || seen.has(norm(value)) || ac.items.length >= 6) continue;
      seen.add(norm(value));
      const [main, ...rest] = value.split(', ');
      ac.items.push({ value, main, sub: rest.join(', ') });
    }
    if (visible()) acShow();
  };
  const vlaanderen = fetch('https://geo.api.vlaanderen.be/geolocation/v4/Suggestion?' + new URLSearchParams({ q, c: '5' }), { signal: sig })
    .then((r) => (r.ok ? r.json() : {}))
    .then((j) => add(j.SuggestionResult || []));
  const typedNumber = (q.match(/\b(\d+[a-zA-Z]?)\b(?!.*\b\d{4}\b)/) || [])[1];
  // Photon is soms erg traag: antwoorden worden onthouden en we wachten er hooguit 6 s op. De vraag loopt
  // op de achtergrond verder, zodat het antwoord bij een volgende poging meteen klaarstaat.
  let photonReq = photonCache.get(q);
  if (!photonReq) {
    photonReq = fetch('https://photon.komoot.io/api/?' + new URLSearchParams({ q, limit: '7', lang: 'default', lat: '51.2', lon: '4.4' }),
      { signal: AbortSignal.timeout(60000) })
      .then((r) => (r.ok ? r.json() : {}))
      .catch((e) => { photonCache.delete(q); throw e; });
    photonCache.set(q, photonReq);
  }
  const photon = Promise.race([photonReq, new Promise((_, rej) => setTimeout(() => rej(Object.assign(new Error('traag'), { name: 'TimeoutError' })), 6000))])
    .then(({ features = [] }) => add(features.map((f) => formatPlace(f.properties, typedNumber))));
  const res = await Promise.allSettled([vlaanderen, photon]);
  for (const r of res) if (r.status === 'rejected' && r.reason?.name !== 'AbortError' && r.reason?.name !== 'TimeoutError') console.warn('Suggesties mislukt', r.reason);
  if (sig.aborted) return;
  ac.loading = false;
  if (visible()) acShow();
}

// Koppelt adres-suggesties aan een invoerveld + de <ul class="ac-list"> ernaast.
function attachAc(ta, ul, onEnter) {
  ta.setAttribute('role', 'combobox');
  ta.setAttribute('aria-autocomplete', 'list');
  ta.setAttribute('autocomplete', 'off');
  ta.addEventListener('input', () => {
    if (ac.ta !== ta) acClose();
    ac.ta = ta; ac.ul = ul;
    clearTimeout(ac.timer);
    const q = ta.value.replace(/\s+/g, ' ').trim();
    if (q.length < 4) { ac.ctrl?.abort(); ac.loading = false; return acClose(); }
    ac.timer = setTimeout(() => acFetch(q), 250);
  });
  ta.addEventListener('keydown', (e) => {
    if (ac.ta !== ta || ul.hidden) {
      if (e.key === 'Enter') { e.preventDefault(); onEnter?.(); }
      return;
    }
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      const n = ac.items.length;
      ac.active = (ac.active + (e.key === 'ArrowDown' ? 1 : -1) + n + 1) % (n + 1);
      if (ac.active === n) ac.active = -1;
      acShow();
    } else if (e.key === 'Enter') {
      e.preventDefault();
      if (ac.active >= 0) acPick(ac.active); else { ac.ctrl?.abort(); ac.loading = false; acClose(); onEnter?.(); }
    } else if (e.key === 'Escape') {
      e.preventDefault(); e.stopPropagation(); acClose();
    }
  });
  ta.addEventListener('blur', () => setTimeout(() => { if (ac.ta === ta && document.activeElement !== ta) { ac.ctrl?.abort(); ac.loading = false; acClose(); } }, 150));
}

attachAc($('#editForm').adres, $('#acList'), () => $('#editForm').requestSubmit());
attachAc($('#settingsForm').home, $('#acHome'));
attachAc($('#settingsForm').work, $('#acWork'));
attachAc($('#ritFree'), $('#acRit'), () => addFreeStop());

/* ---------- dialogen ---------- */
function openEdit(entry) {
  const f = $('#editForm');
  state.editingId = entry ? entry.id : null;
  $('#editTitle').textContent = entry ? 'Adres wijzigen' : 'Adres toevoegen';
  f.naam.value = entry ? entry.naam : '';
  f.adres.value = entry ? entry.adres : '';
  $('#people').replaceChildren();
  for (const p of entry ? personenOf(entry) : []) addPersonRow(p);
  $('#deleteBtn').hidden = !entry;
  $('#editMsg').textContent = '';
  acClose();
  $('#editDlg').showModal();
  if (!entry) f.naam.focus();
}

function addPersonRow(p = {}) {
  const naam = el('input', { class: 'pr-naam', placeholder: 'Naam', 'aria-label': 'Naam' });
  const nr = el('input', { class: 'pr-nr', type: 'tel', inputmode: 'tel', placeholder: 'Gsm (optioneel)', 'aria-label': 'Gsm-nummer (optioneel)' });
  const dag = el('select', { class: 'pr-dag', 'aria-label': 'Verjaardag: dag' }, el('option', { value: '' }, 'dag'),
    ...Array.from({ length: 31 }, (_, i) => el('option', { value: String(i + 1) }, String(i + 1))));
  const maand = el('select', { class: 'pr-maand', 'aria-label': 'Verjaardag: maand' }, el('option', { value: '' }, 'maand'),
    ...MAANDEN.map((m, i) => el('option', { value: String(i + 1) }, m)));
  const jaar = el('input', { class: 'pr-jaar', type: 'number', inputmode: 'numeric', min: '1900', max: String(new Date().getFullYear()),
    placeholder: 'jaar?', 'aria-label': 'Geboortejaar (optioneel)', title: 'Geboortejaar (optioneel). Leeg laten als je enkel de verjaardag kent.' });
  const warn = el('p', { class: 'phone-warn ph-warn' });
  const move = (dir) => {
    const other = dir < 0 ? row.previousElementSibling : row.nextElementSibling;
    if (other) dir < 0 ? row.parentNode.insertBefore(row, other) : row.parentNode.insertBefore(other, row);
    updatePersonCtl();
  };
  const ctl = el('div', { class: 'pr-ctl' },
    el('button', { type: 'button', class: 'pr-up', title: 'Naar boven', 'aria-label': 'Persoon naar boven', onclick: () => move(-1) }, '↑'),
    el('button', { type: 'button', class: 'pr-down', title: 'Naar beneden', 'aria-label': 'Persoon naar beneden', onclick: () => move(1) }, '↓'),
    el('button', { type: 'button', class: 'pr-del', title: 'Verwijder persoon', 'aria-label': 'Verwijder persoon', onclick: () => { row.remove(); updatePersonCtl(); } }, '×'));
  const row = el('div', { class: 'person-row' }, naam, nr, ctl, dag, maand, jaar, warn);
  naam.value = p.naam || ''; nr.value = p.nummer ? normPhone(p.nummer) : '';
  dag.value = p.dag ? String(p.dag) : ''; maand.value = p.maand ? String(p.maand) : ''; jaar.value = p.jaar || '';
  const check = () => {
    const r = readPerson(row);
    const issue = nr.value.trim() ? phoneIssue(nr.value) : '';
    nr.classList.toggle('invalid', !!issue);
    warn.textContent = r.error ? '⚠ ' + r.error : issue ? '⚠ ' + issue : '';
  };
  nr.addEventListener('blur', () => { if (nr.value.trim()) nr.value = normPhone(nr.value); check(); });
  nr.addEventListener('input', () => { if (nr.classList.contains('invalid')) check(); });
  for (const x of [dag, maand, jaar]) x.addEventListener('change', check);
  if (p.nummer) check();
  $('#people').append(row);
  updatePersonCtl();
  return row;
}
// ↑ bij de eerste en ↓ bij de laatste persoon uitschakelen
function updatePersonCtl() {
  const rows = [...$('#people').children];
  rows.forEach((r, i) => { r.querySelector('.pr-up').disabled = i === 0; r.querySelector('.pr-down').disabled = i === rows.length - 1; });
}
// Leest een rij: { value } (null als de rij leeg is) of { error }
function readPerson(row) {
  const naam = row.querySelector('.pr-naam').value.trim();
  const nrTxt = row.querySelector('.pr-nr').value.trim();
  const dag = +row.querySelector('.pr-dag').value, maand = +row.querySelector('.pr-maand').value;
  const jaarTxt = row.querySelector('.pr-jaar').value.trim();
  if (!naam && !nrTxt && !dag && !maand && !jaarTxt) return { value: null };
  if (!naam) return { error: 'geef elke persoon een naam' };
  const p = { naam };
  if (nrTxt) p.nummer = normPhone(nrTxt);
  if (dag || maand || jaarTxt) {
    if (!dag || !maand) return { error: 'kies voor de verjaardag een dag én een maand' };
    const jaar = jaarTxt ? +jaarTxt : undefined;
    if (jaar !== undefined && (!Number.isInteger(jaar) || jaar < 1900 || jaar > new Date().getFullYear())) return { error: 'ongeldig geboortejaar' };
    if (dag > daysInMonth(maand, jaar)) return { error: maand === 2 && dag === 29 ? `${jaar} is geen schrikkeljaar` : `${MAANDEN[maand - 1]} heeft geen ${dag} dagen` };
    Object.assign(p, { dag, maand }, jaar ? { jaar } : {});
  }
  return { value: p };
}
$('#addPersonBtn').addEventListener('click', () => addPersonRow().querySelector('.pr-naam').focus());

// Knop toont "Bezig…" tijdens fn(). De oorspronkelijke tekst wordt één keer onthouden,
// en een tweede klik terwijl de knop bezig is, doet niets.
async function busy(btn, fn, msgEl) {
  if (btn.dataset.busy) return false;
  btn.dataset.label ??= btn.textContent;
  btn.dataset.busy = '1';
  btn.disabled = true;
  btn.textContent = 'Bezig…';
  try { await fn(); return true; } catch (e) { if (msgEl) msgEl.textContent = e.message; else toast(e.message); return false; }
  finally { delete btn.dataset.busy; btn.disabled = false; btn.textContent = btn.dataset.label; }
}

$('#editForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  const rows = [...$('#people').querySelectorAll('.person-row')].map(readPerson);
  const err = rows.find((r) => r.error);
  if (err) { $('#editMsg').textContent = 'Personen: ' + err.error + '.'; return; }
  const item = withPersonen({ naam: f.naam.value.trim(), adres: f.adres.value.trim().replace(/\s*\n\s*/g, ', ') },
    rows.map((r) => r.value).filter(Boolean));
  if (!item.adres) return;
  if (!item.naam && !item.personen.length) { $('#editMsg').textContent = 'Geef een naam, of voeg minstens één persoon toe.'; f.naam.focus(); return; }
  const id = state.editingId;
  const ok = await busy($('#saveBtn'), () => persist((list) => {
    if (id) {
      const i = list.findIndex((x) => x.id === id);
      if (i < 0) throw new Error('Dit adres bestaat niet meer.');
      list[i] = { ...list[i], ...item };
    } else {
      list.push({ id: crypto.randomUUID(), ...item });
    }
    return list;
  }, `${id ? 'Wijzig' : 'Voeg toe'} adres`), $('#editMsg'));
  if (ok) { $('#editDlg').close(); toast('Opgeslagen ✓'); }
});

$('#deleteBtn').addEventListener('click', async () => {
  const id = state.editingId;
  const e = state.entries.find((x) => x.id === id);
  if (!e || !confirm(`"${naamVan(e)}" verwijderen?`)) return;
  const ok = await busy($('#deleteBtn'), () => persist((list) => list.filter((x) => x.id !== id), 'Verwijder adres'), $('#editMsg'));
  if (ok) { $('#editDlg').close(); toast('Verwijderd'); }
});

const tokenEditable = () => !token() || state.tokenInvalid;

function openSettings(msg = '') {
  const f = $('#settingsForm');
  f.token.value = '';
  f.repo.value = repoName();
  // Een bewaard token kan hier niet overschreven worden, tenzij GitHub het weigert (verlopen/ingetrokken).
  const canSetToken = tokenEditable();
  $('#tokenSection').hidden = !canSetToken;
  $('#saveSettingsRow').hidden = !canSetToken;
  $('#tokenStatus').textContent = !token() ? 'Nog geen GitHub-token ingesteld.'
    : state.tokenInvalid ? '⚠ GitHub weigert het bewaarde token (verlopen of ingetrokken). Plak een nieuw token.'
    : '✓ GitHub-token is ingesteld. Bewerken kan op elk toestel met het wachtwoord.';
  f.newPw.value = f.newPw2.value = '';
  f.home.value = state.plaatsen.home || '';
  f.work.value = state.plaatsen.work || '';
  $('#settingsMsg').textContent = msg;
  if (!$('#settingsDlg').open) $('#settingsDlg').showModal();
}

$('#settingsForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const f = ev.target;
  if (!tokenEditable()) return;
  const t = f.token.value.trim(), r = f.repo.value.trim();
  r ? localStorage.setItem(LS.repo, r) : localStorage.removeItem(LS.repo);
  if (t && t !== token()) {
    const ok = await busy(ev.submitter || $('#saveSettingsBtn'),
      () => persist((list) => list, 'Bewaar GitHub-token (versleuteld)', { newToken: t }), $('#settingsMsg'));
    if (!ok) return;
  }
  $('#settingsDlg').close();
  toast(t ? 'Token versleuteld bewaard ✓' : 'Instellingen bewaard');
});

$('#savePlacesBtn').addEventListener('click', async () => {
  const f = $('#settingsForm');
  const home = f.home.value.trim().replace(/\s*\n\s*/g, ', '), work = f.work.value.trim().replace(/\s*\n\s*/g, ', ');
  const ok = await busy($('#savePlacesBtn'), () => persist((list, p) => {
    const pl = { ...(p.plaatsen || {}) };
    home ? (pl.home = home) : delete pl.home;
    work ? (pl.work = work) : delete pl.work;
    p.plaatsen = pl;
    return list;
  }, 'Wijzig Home/Work'), $('#settingsMsg'));
  if (ok) { $('#settingsDlg').close(); toast('Home/Work bewaard ✓'); }
});

function goPlace(k) {
  const a = state.plaatsen[k];
  if (a) return window.open(mapsUrl(a), '_blank', 'noopener');
  openSettings(`Stel eerst je ${k === 'home' ? 'Home' : 'Work'}-adres in.`);
  $('#settingsForm')[k].focus();
}
$('#homeBtn').addEventListener('click', () => goPlace('home'));
$('#ritBtn').addEventListener('click', openRit);
$('#workBtn').addEventListener('click', () => goPlace('work'));

$('#changePwBtn').addEventListener('click', async () => {
  const f = $('#settingsForm');
  const msg = $('#settingsMsg');
  if (f.newPw.value.length < 8) { msg.textContent = 'Gebruik minstens 8 tekens.'; return; }
  if (f.newPw.value !== f.newPw2.value) { msg.textContent = 'Wachtwoorden zijn niet gelijk.'; return; }
  const ok = await busy($('#changePwBtn'), async () => {
    const salt = toB64(crypto.getRandomValues(new Uint8Array(16)));
    const key = await deriveKey(f.newPw.value, salt, ITER);
    await persist((list) => list, 'Wijzig wachtwoord', { newKey: { key, salt, iter: ITER } });
  }, msg);
  if (ok) { $('#settingsDlg').close(); toast('Wachtwoord gewijzigd ✓'); }
});

$('#lockBtn').addEventListener('click', () => {
  if (!confirm('Dit toestel vergrendelen? Je moet daarna opnieuw het wachtwoord ingeven.')) return;
  Object.values(LS).forEach((k) => localStorage.removeItem(k));
  localStorage.removeItem(LS.rit + '.start');
  localStorage.removeItem(LS.rit + '.edit');
  location.reload();
});

document.querySelectorAll('[data-close]').forEach((b) => b.addEventListener('click', () => b.closest('dialog').close()));

/* ---------- ritplanner ---------- */
// De rit wordt per toestel bewaard (localStorage); stops zijn { label, adres }.
const MAX_STOPS = 10;
let rit = [];
try { rit = JSON.parse(localStorage.getItem(LS.rit) || '[]'); } catch { rit = []; }
const saveRit = () => localStorage.setItem(LS.rit, JSON.stringify(rit));
const PLACE_LABEL = { home: '🏠 Home', work: '💼 Work' };

// Adres van een stop: bij een gekoppelde persoon het huidige adres (verhuisd = meteen juist).
const stopAdres = (st) => (st.entryId && state.entries.find((e) => e.id === st.entryId)?.adres) || st.adres;

// origin: adres, "lat,lng", of '' (= huidige locatie; de Maps-app op Android houdt dan enkel de eerste stop)
function ritUrlFor(stops, start, origin) {
  const from = origin ?? (start ? mapsQuery(state.plaatsen[start] || '') : '');
  const segs = [from, ...stops.map((st) => mapsQuery(stopAdres(st)))];
  return 'https://www.google.com/maps/dir/' + segs.map(encodeURIComponent).join('/');
}
const ritUrl = (origin) => ritUrlFor(rit, $('#ritStart').value, origin);

function currentPosition() {
  return new Promise((resolve, reject) => {
    if (!navigator.geolocation) return reject(new Error('Locatie wordt niet ondersteund.'));
    navigator.geolocation.getCurrentPosition(
      (p) => resolve(`${p.coords.latitude.toFixed(6)},${p.coords.longitude.toFixed(6)}`),
      (e) => reject(new Error(e.code === 1 ? 'Geen toestemming voor je locatie.' : 'Je locatie kon niet bepaald worden.')),
      { enableHighAccuracy: false, timeout: 10000, maximumAge: 60000 });
  });
}

async function launchRit(stops, start, btn) {
  if (!stops.length) return;
  if (start && !state.plaatsen[start]) start = '';
  // Met een vast vertrekpunt of één stop volstaat de gewone link.
  if (start || stops.length === 1) return void (location.href = ritUrlFor(stops, start));
  const old = btn.textContent;
  btn.textContent = 'Locatie bepalen…';
  try {
    location.href = ritUrlFor(stops, start, await currentPosition());
  } catch (err) {
    $('#ritMsg').textContent = `${err.message} Kies Home of Work als vertrek, of sta locatie toe.`;
  } finally {
    btn.textContent = old;
  }
}

function startRit(e) {
  e.preventDefault();
  launchRit(rit, $('#ritStart').value, $('#ritGo'));
}

/* opgeslagen ritten (gedeeld met de app via payload.ritten) */
const START_LABEL = { '': '📍 Huidige locatie', home: '🏠 Home', work: '💼 Work' };

function renderSaved() {
  const box = $('#ritSaved');
  const list = [...state.ritten].sort((a, b) => a.naam.localeCompare(b.naam, 'nl'));
  $('#ritSavedWrap').hidden = !list.length;
  box.replaceChildren(...list.map((r) => {
    const go = el('button', { type: 'button', class: 'primary small-btn', onclick: () => launchRit(r.stops || [], r.start || '', go) }, 'Start');
    return el('li', { class: 'saved-rit' },
      el('div', { class: 'rit-main' },
        el('strong', {}, r.naam),
        el('small', {}, `${START_LABEL[r.start || ''] || ''} → ${(r.stops || []).map((st) => st.label).join(' → ')}`)),
      el('div', { class: 'saved-ctl' },
        go,
        el('button', { type: 'button', class: 'small-btn', title: 'Pas deze rit aan en bewaar opnieuw', onclick: () => editSaved(r) }, 'Bewerk'),
        el('button', { type: 'button', class: 'small-btn ghost', title: 'Verwijder rit', 'aria-label': `Verwijder rit ${r.naam}`, onclick: (ev) => deleteSaved(r, ev.currentTarget) }, '×')));
  }));
}

// De rit die in de planner bewerkt wordt ({id, naam}); "Bewaar rit" overschrijft die dan zonder naamvraag.
const EDIT_KEY = LS.rit + '.edit';
function getEditRit() {
  try {
    const e = JSON.parse(localStorage.getItem(EDIT_KEY) || 'null');
    return e && state.ritten.some((r) => r.id === e.id) ? e : null;
  } catch { return null; }
}
function setEditRit(e) {
  e ? localStorage.setItem(EDIT_KEY, JSON.stringify(e)) : localStorage.removeItem(EDIT_KEY);
}

function editSaved(r) {
  rit = (r.stops || []).map((st) => ({ ...st, adres: stopAdres(st) }));
  saveRit();
  $('#ritStart').value = r.start && state.plaatsen[r.start] ? r.start : '';
  localStorage.setItem(LS.rit + '.start', $('#ritStart').value);
  setEditRit({ id: r.id, naam: r.naam });
  renderRit();
  $('#ritDlg').scrollTop = 0;
}

async function saveCurrentRit() {
  if ($('#ritSave').dataset.busy) return;
  if (!rit.length) { $('#ritMsg').textContent = 'Voeg eerst stops toe.'; return; }
  const editing = getEditRit();
  let naam = editing?.naam;
  if (!editing) {
    naam = (prompt('Naam voor deze rit:') || '').trim();
    if (!naam) return;
    const bestaat = state.ritten.some((r) => r.naam.toLowerCase() === naam.toLowerCase());
    if (bestaat && !confirm(`Er bestaat al een rit "${naam}". Overschrijven?`)) return;
  }
  const nieuw = { naam, start: $('#ritStart').value, stops: rit.map(({ label, adres, entryId }) => (entryId ? { label, adres, entryId } : { label, adres })), gewijzigd: new Date().toISOString() };
  let savedId = editing?.id;
  const ok = await busy($('#ritSave'), () => persist((list, p) => {
    const ritten = [...(p.ritten || [])];
    let i = editing ? ritten.findIndex((r) => r.id === editing.id) : -1;
    if (i < 0) i = ritten.findIndex((r) => r.naam.toLowerCase() === naam.toLowerCase());
    if (i >= 0) { ritten[i] = { ...ritten[i], ...nieuw }; savedId = ritten[i].id; } else { savedId = crypto.randomUUID(); ritten.push({ id: savedId, ...nieuw }); }
    p.ritten = ritten;
    return list;
  }, 'Bewaar rit'), $('#ritMsg'));
  if (ok) { setEditRit({ id: savedId, naam }); renderRit(); toast(`Rit "${naam}" bewaard ✓`); }
}

async function deleteSaved(r, btn) {
  if (!confirm(`Rit "${r.naam}" verwijderen?`)) return;
  const ok = await busy(btn, () => persist((list, p) => {
    p.ritten = (p.ritten || []).filter((x) => x.id !== r.id);
    return list;
  }, 'Verwijder rit'), $('#ritMsg'));
  if (ok) { if (getEditRit() === null) setEditRit(null); renderRit(); toast('Rit verwijderd'); }
}

function renderRit() {
  const ol = $('#ritStops');
  ol.replaceChildren(...rit.map((s, i) => {
    const mv = (d) => () => { const j = i + d; [rit[i], rit[j]] = [rit[j], rit[i]]; saveRit(); renderRit(); };
    return el('li', { class: 'rit-stop' },
      el('span', { class: 'rit-nr' }, String(i + 1)),
      el('div', { class: 'rit-main' }, el('strong', {}, s.label),
        el('a', { href: mapsUrl(s.adres), target: '_blank', rel: 'noopener', class: 'rit-addr', title: 'Enkel naar deze stop navigeren' }, s.adres)),
      el('div', { class: 'rit-ctl' },
        el('button', { type: 'button', title: 'Hoger', 'aria-label': 'Hoger', ...(i === 0 ? { disabled: '' } : {}), onclick: mv(-1) }, '↑'),
        el('button', { type: 'button', title: 'Lager', 'aria-label': 'Lager', ...(i === rit.length - 1 ? { disabled: '' } : {}), onclick: mv(1) }, '↓'),
        el('button', { type: 'button', title: 'Verwijder', 'aria-label': 'Verwijder stop', onclick: () => { rit.splice(i, 1); saveRit(); renderRit(); } }, '×')));
  }));
  $('#ritEmpty').hidden = rit.length > 0;
  $('#ritOptRow').hidden = rit.length < 2;
  $('#ritOptMsg').textContent = optNote && optNote.key === ritKey() ? optNote.text : '';
  scheduleDuration();
  const go = $('#ritGo');
  go.href = rit.length ? ritUrl() : '#';
  go.classList.toggle('disabled', !rit.length);
  for (const k of ['home', 'work']) {
    $(`#ritAdd_${k}`).disabled = !state.plaatsen[k];
    $(`#ritStart option[value="${k}"]`).disabled = !state.plaatsen[k];
  }
  if ($('#ritStart').value && !state.plaatsen[$('#ritStart').value]) $('#ritStart').value = '';
  $('#ritMsg').textContent = rit.length >= MAX_STOPS ? `Maximaal ${MAX_STOPS} stops in één rit.` : '';
  if (!$('#ritSave').dataset.busy) $('#ritSave').disabled = !rit.length;
  const editing = getEditRit();
  if (!editing) setEditRit(null);
  $('#ritEditing').hidden = !editing;
  $('#ritEditName').textContent = editing ? editing.naam : '';
  renderSaved();
}

/* ---------- beste volgorde ---------- */
// Coördinaten: eerst de adresdienst van de Vlaamse overheid (snel), anders OpenStreetMap (Nominatim,
// dan Photon). Rijtijden tussen alle punten komen van OSRM. Alles blijft enkel in het geheugen.
const ritKey = () => rit.map((st) => st.adres).join('|') + '#' + $('#ritStart').value;
let optNote = null;
const geoCache = new Map();
let nominatimLast = 0;
async function nominatim(q) { // max. 1 vraag per seconde (gebruiksvoorwaarden)
  const wait = nominatimLast + 1100 - Date.now();
  if (wait > 0) await new Promise((r) => setTimeout(r, wait));
  nominatimLast = Date.now();
  return fetch('https://nominatim.openstreetmap.org/search?' + new URLSearchParams({ q, format: 'jsonv2', limit: '1', addressdetails: '1' }),
    { signal: AbortSignal.timeout(8000) }).then((r) => r.json());
}
async function geocode(adres) {
  const q = adres.replace(/[,\s]+bus\s*\w+/i, '').trim();
  if (/^-?\d+\.\d+,\s*-?\d+\.\d+$/.test(q)) { const [la, lo] = q.split(',').map(Number); return [la, lo]; }
  if (geoCache.has(q)) return geoCache.get(q);
  const pc = (q.match(/\b(\d{4})\b(?!\s*[A-Z]{2}\b)/) || [])[1];
  let hit = null;
  if (pc && !/nederland|netherlands|france|deutschland|germany/i.test(q)) {
    try {
      const j = await fetch('https://geo.api.vlaanderen.be/geolocation/v4/Location?' + new URLSearchParams({ q, c: '1' })).then((r) => r.json());
      const l = j.LocationResult?.[0];
      if (l && l.Zipcode === pc) hit = [l.Location.Lat_WGS84, l.Location.Lon_WGS84];
    } catch { /* volgende bron */ }
  }
  // Nominatim: eerst alles, dan zonder het eerste deel (bv. de naam van een zaak), dan enkel postcode + gemeente.
  const parts = mapsQuery(q).split(/,\s*/);
  const pcPart = parts.find((x) => /\b\d{4}\b/.test(x));
  const variants = [...new Set([parts.join(', '), parts.slice(1).join(', '), pcPart])].filter((v) => v && v.length > 3);
  for (const v of variants) {
    if (hit) break;
    try {
      const j = await nominatim(v);
      const vpc = (v.match(/\b(\d{4})\b/) || [])[1]; // postcode in de vraag? dan moet die kloppen
      if (j[0] && (!vpc || (j[0].address?.postcode || '').replace(/\D/g, '').startsWith(vpc))) hit = [+j[0].lat, +j[0].lon];
    } catch { /* volgende */ }
  }
  if (!hit) {
    try {
      const j = await fetch('https://photon.komoot.io/api/?' + new URLSearchParams({ q, limit: '1', lat: '51.2', lon: '4.4' }),
        { signal: AbortSignal.timeout(25000) }).then((r) => r.json());
      const c = j.features?.[0]?.geometry?.coordinates;
      if (c) hit = [c[1], c[0]];
    } catch { /* niet gevonden */ }
  }
  if (hit) geoCache.set(q, hit);
  return hit;
}

// Kortste open route vanaf punt 0 langs alle andere punten. fixedLast: het laatste punt blijft het einde.
function bestOrder(d, fixedLast) {
  const n = d.length - 1; // aantal stops
  const free = Array.from({ length: fixedLast ? n - 1 : n }, (_, i) => i + 1);
  const endCost = (last) => (fixedLast ? d[last][n] : 0);
  let best = Infinity, bestPath = null;
  if (free.length <= 9) {
    const path = [], used = new Array(n + 1).fill(false);
    const dfs = (last, cost) => {
      if (cost >= best) return;
      if (path.length === free.length) { const c = cost + endCost(last); if (c < best) { best = c; bestPath = [...path]; } return; }
      for (const k of free) if (!used[k]) { used[k] = true; path.push(k); dfs(k, cost + d[last][k]); path.pop(); used[k] = false; }
    };
    dfs(0, 0);
  } else { // veel stops: dichtstbijzijnde eerst, daarna 2-opt
    let p = [], left = new Set(free), last = 0;
    while (left.size) { let m = null; for (const k of left) if (m === null || d[last][k] < d[last][m]) m = k; p.push(m); left.delete(m); last = m; }
    const cost = (q) => q.reduce((c, k, i) => c + d[i ? q[i - 1] : 0][k], 0) + endCost(q[q.length - 1]);
    for (let improved = true; improved;) {
      improved = false;
      for (let i = 0; i < p.length - 1; i++) for (let j = i + 1; j < p.length; j++) {
        const q = [...p.slice(0, i), ...p.slice(i, j + 1).reverse(), ...p.slice(j + 1)];
        if (cost(q) < cost(p) - 1) { p = q; improved = true; }
      }
    }
    bestPath = p; best = cost(p);
  }
  return { order: fixedLast ? [...bestPath, n] : bestPath, cost: best };
}

const fmtDur = (sec) => { const m = Math.round(sec / 60); return m < 60 ? `${m} min` : `${Math.floor(m / 60)} u ${m % 60} min`; };

// Rijtijd van de rit zoals hij nu staat; wordt telkens herberekend als de stops of het vertrek veranderen.
const durState = { key: '', text: '' };
let durTimer;
const setDur = (t) => { $('#ritDur').textContent = t; };
function scheduleDuration() {
  clearTimeout(durTimer);
  const key = ritKey();
  if (!rit.length || !$('#ritDlg').open) return setDur('');
  if (durState.key === key) return setDur(durState.text);
  setDur('🚗 Rijtijd berekenen…');
  durTimer = setTimeout(() => computeDuration(key), 700);
}
async function computeDuration(key) {
  const done = (text) => { durState.key = key; durState.text = text; if (ritKey() === key) setDur(text); };
  try {
    const start = $('#ritStart').value;
    let origin = start && state.plaatsen[start] ? state.plaatsen[start] : null;
    if (!origin) { // huidige locatie: enkel als je dat al toegestaan hebt (geen onverwachte vraag)
      let granted = false;
      try { granted = (await navigator.permissions.query({ name: 'geolocation' })).state === 'granted'; } catch { /* onbekend */ }
      if (granted) origin = await currentPosition().catch(() => null);
    }
    const labels = [...(origin ? ['het vertrekpunt'] : []), ...rit.map((st) => st.label)];
    const adressen = [...(origin ? [origin] : []), ...rit.map((st) => stopAdres(st))];
    if (adressen.length < 2) return done('');
    const pts = [];
    for (const [i, a] of adressen.entries()) {
      const c = await geocode(a);
      if (ritKey() !== key) return;
      if (!c) return done(`🚗 Rijtijd onbekend: "${labels[i]}" niet gevonden op de kaart.`);
      pts.push(c);
    }
    const j = await fetch(`https://router.project-osrm.org/route/v1/driving/${pts.map(([la, lo]) => `${lo.toFixed(6)},${la.toFixed(6)}`).join(';')}?overview=false`,
      { signal: AbortSignal.timeout(15000) }).then((r) => r.json());
    if (j.code !== 'Ok') throw new Error(j.code);
    const r = j.routes[0];
    done(`🚗 ± ${fmtDur(r.duration)} rijden · ${Math.round(r.distance / 1000)} km${origin ? '' : ' (vanaf de eerste stop)'}`);
  } catch { if (ritKey() === key) { durState.key = ''; setDur('🚗 Rijtijd kon niet berekend worden.'); } }
}

async function optimizeRit() {
  const btn = $('#ritOpt');
  if (rit.length < 2) return;
  const fixedLast = $('#ritOptFixed').checked;
  if (fixedLast && rit.length < 3) { optNote = null; $('#ritOptMsg').textContent = 'Met een vaste eindbestemming heb je minstens 3 stops nodig.'; return; }
  const start = $('#ritStart').value;
  const before = ritKey();
  await busy(btn, async () => {
    const origin = start && state.plaatsen[start] ? state.plaatsen[start] : await currentPosition();
    const adressen = [origin, ...rit.map((st) => stopAdres(st))];
    const pts = [];
    for (const [i, a] of adressen.entries()) {
      $('#ritOptMsg').textContent = `Adressen opzoeken… (${i + 1}/${adressen.length})`;
      const c = await geocode(a);
      if (!c) throw new Error(`Kon "${i ? rit[i - 1].label : 'het vertrekpunt'}" niet op de kaart vinden. Zet de volgorde zelf met ↑ en ↓.`);
      pts.push(c);
    }
    $('#ritOptMsg').textContent = 'Rijtijden berekenen…';
    const j = await fetch(`https://router.project-osrm.org/table/v1/driving/${pts.map(([la, lo]) => `${lo.toFixed(6)},${la.toFixed(6)}`).join(';')}?annotations=duration`,
      { signal: AbortSignal.timeout(15000) }).then((r) => r.json());
    if (j.code !== 'Ok' || j.durations.flat().some((x) => x == null)) throw new Error('Rijtijden konden niet berekend worden. Probeer later opnieuw.');
    if (ritKey() !== before) throw new Error('De stops zijn intussen gewijzigd. Probeer opnieuw.');
    const d = j.durations;
    const nowCost = rit.reduce((c, _, i) => c + d[i][i + 1], 0);
    const { order, cost } = bestOrder(d, fixedLast);
    const same = order.every((k, i) => k === i + 1) || cost >= nowCost - 30;
    if (!same) { rit = order.map((k) => rit[k - 1]); saveRit(); }
    optNote = { key: ritKey(), text: same
      ? `✓ Deze volgorde is al de snelste: ± ${fmtDur(nowCost)} rijden.`
      : `✓ Snelste volgorde: ± ${fmtDur(cost)} rijden (was ${fmtDur(nowCost)}). Pas gerust aan met ↑ en ↓.` };
    renderRit();
  }, $('#ritOptMsg'));
}

function addStop(stop) {
  if (rit.length >= MAX_STOPS) { $('#ritMsg').textContent = `Maximaal ${MAX_STOPS} stops in één rit.`; return; }
  rit.push(stop); saveRit(); renderRit();
}

function renderRitResults() {
  const q = $('#ritSearch').value;
  const box = $('#ritResults');
  if (!q.trim()) return box.replaceChildren();
  box.replaceChildren(...search(state.entries, q).slice(0, 5).map(({ e }) =>
    el('button', { type: 'button', class: 'rit-result', onclick: () => {
      addStop({ label: naamVan(e), adres: e.adres, entryId: e.id });
      $('#ritSearch').value = ''; box.replaceChildren(); $('#ritSearch').focus();
    } }, el('strong', {}, '＋ ' + naamVan(e)), el('small', {}, e.adres))));
}

function addFreeStop() {
  const v = $('#ritFree').value.trim().replace(/\s*\n\s*/g, ', ');
  if (!v) return;
  acClose();
  addStop({ label: v.split(',')[0], adres: v });
  $('#ritFree').value = '';
}

function openRit() {
  $('#ritSearch').value = ''; $('#ritResults').replaceChildren(); $('#ritFree').value = '';
  $('#ritStart').value = localStorage.getItem(LS.rit + '.start') || '';
  $('#ritDlg').showModal();
  renderRit();
  $('#ritSearch').focus();
}

$('#ritSearch').addEventListener('input', renderRitResults);
$('#ritSearch').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') { e.preventDefault(); $('#ritResults').querySelector('button')?.click(); }
});
$('#ritAddFree').addEventListener('click', addFreeStop);
for (const k of ['home', 'work']) $(`#ritAdd_${k}`).addEventListener('click', () => addStop({ label: PLACE_LABEL[k], adres: state.plaatsen[k] }));
$('#ritStart').addEventListener('change', () => { localStorage.setItem(LS.rit + '.start', $('#ritStart').value); renderRit(); });
$('#ritClear').addEventListener('click', () => { if (rit.length && confirm('Alle stops wissen?')) { rit = []; setEditRit(null); saveRit(); renderRit(); } });
$('#ritStopEdit').addEventListener('click', () => { setEditRit(null); rit = []; saveRit(); renderRit(); });
$('#ritSave').addEventListener('click', saveCurrentRit);
$('#ritOpt').addEventListener('click', optimizeRit);
// Laatste stop vast: standaard aan, de keuze wordt onthouden.
$('#ritOptFixed').checked = localStorage.getItem(LS.rit + '.fixedLast') !== '0';
$('#ritOptFixed').addEventListener('change', () => localStorage.setItem(LS.rit + '.fixedLast', $('#ritOptFixed').checked ? '1' : '0'));
$('#ritGo').addEventListener('click', startRit);

// Eenmalig: zet losse telefoons/verjaardagen om naar personen (en nummers naar één formaat), en bewaar meteen.
function needsMigration(e) {
  if (!Array.isArray(e.personen)) return true;
  return e.personen.some((p) => p.nummer && normPhone(p.nummer) !== p.nummer);
}
const migrateEntry = (e) => withPersonen(e, personenOf(e).map((p) => (p.nummer ? { ...p, nummer: normPhone(p.nummer) } : p)));
async function migrateData() {
  if (!token() || state.tokenInvalid || !state.entries.some(needsMigration)) return;
  try {
    await persist((list) => list.map((e) => (needsMigration(e) ? migrateEntry(e) : e)), 'Zet telefoons en verjaardagen om naar personen');
  } catch (e) { console.warn('Omzetten naar personen mislukt', e); }
}

/* ---------- opstart ---------- */
function showApp() {
  $('#lock').hidden = true;
  $('#app').hidden = false;
  render();
  $('#q').focus();
  refreshFromApi().then(migrateData);
}

$('#unlockForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const btn = ev.submitter || ev.target.querySelector('button');
  $('#lockMsg').textContent = '';
  btn.disabled = true; btn.textContent = 'Bezig…';
  try {
    const key = await deriveKey($('#pw').value, state.file.salt, state.file.iter);
    applyPayload(await decryptPayload(state.file, key));
    state.key = key;
    if ($('#remember').checked) await rememberKey(key, state.file.salt);
    showApp();
  } catch {
    $('#lockMsg').textContent = 'Verkeerd wachtwoord.';
    $('#pw').select();
  } finally {
    btn.disabled = false; btn.textContent = 'Ontgrendel';
  }
});

$('#q').addEventListener('input', render);
$('#q').addEventListener('keydown', (e) => { if (e.key === 'Escape') { e.target.value = ''; render(); } });
$('#addBtn').addEventListener('click', () => openEdit(null));
$('#settingsBtn').addEventListener('click', () => openSettings());
document.addEventListener('keydown', (e) => {
  if (e.key === '/' && document.activeElement !== $('#q') && !document.querySelector('dialog[open]') && !$('#app').hidden) {
    e.preventDefault(); $('#q').focus();
  }
});

(async function init() {
  try {
    state.file = await loadFile();
  } catch (e) {
    $('#lock').hidden = false;
    $('#lockMsg').textContent = e.message;
    return;
  }
  const key = await loadRememberedKey(state.file.salt);
  if (key) {
    try {
      applyPayload(await decryptPayload(state.file, key));
      state.key = key;
      return showApp();
    } catch { /* opgeslagen sleutel klopt niet meer */ }
  }
  $('#lock').hidden = false;
  $('#pw').focus();
})();
for (const id of ['#contactCall', '#contactWa']) $(id).addEventListener('click', () => setTimeout(() => $('#contactDlg').close(), 300));
