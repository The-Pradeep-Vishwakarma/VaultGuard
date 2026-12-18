import { api, session } from '../utils/api.js';
import { deriveKeys, importKey, encrypt, decrypt, generatePassword } from '../utils/crypto.js';
import { checkPassword } from '../utils/hibp.js';

const $ = id => document.getElementById(id);
const MASK = '\u2022'.repeat(10);
let key = null;   // AES CryptoKey, held in memory only
let items = [];   // vault rows, each with a decrypted `password` field (memory only)

// ---------- helpers ----------
function el(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === 'class') n.className = v;
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v);
  }
  n.append(...kids.filter(Boolean)); // textContent-style appends => no XSS from stored data
  return n;
}
let toastTimer;
function toast(msg) {
  const t = $('toast'); t.textContent = msg; t.hidden = false;
  clearTimeout(toastTimer); toastTimer = setTimeout(() => (t.hidden = true), 3000);
}
const show = view => { $('auth-view').hidden = view !== 'auth'; $('vault-view').hidden = view !== 'vault'; };
const safeHref = u => (/^https?:\/\//i.test(u) ? u : '#');

async function lock(message = '') {
  await session.clear(); key = null; items = [];
  show('auth'); $('auth-msg').textContent = message;
}
function handleError(e) {
  if (e.status === 401) return lock('Session expired. Please sign in again.');
  toast(e.message);
}

// ---------- auth ----------
async function authenticate(mode) {
  const email = $('auth-email').value.trim().toLowerCase();
  const master = $('auth-master').value;
  const msg = $('auth-msg'); msg.textContent = '';
  if (!email || master.length < 10) { msg.textContent = 'Enter your email and a master password of at least 10 characters.'; return; }
  const buttons = [$('btn-login'), $('btn-register')];
  buttons.forEach(b => (b.disabled = true));
  try {
    const { authKey, encKey } = await deriveKeys(email, master);
    const { token } = await api[mode](email, authKey);
    await session.set({ token, encKey, email });
    $('auth-master').value = '';
    key = await importKey(encKey);
    show('vault');
    await loadVault();
  } catch (e) { msg.textContent = e.message; }
  finally { buttons.forEach(b => (b.disabled = false)); }
}

// ---------- vault ----------
async function loadVault() {
  try {
    const rows = await api.list();
    items = await Promise.all(rows.map(async r => {
      try { return { ...r, password: await decrypt(key, r.encrypted_password) }; }
      catch { return { ...r, password: '', broken: true }; }
    }));
    render();
  } catch (e) { handleError(e); }
}

function render() {
  const q = $('search').value.trim().toLowerCase();
  const list = items.filter(i => i.title.toLowerCase().includes(q) || i.url.toLowerCase().includes(q));
  const bad = items.filter(i => i.is_compromised).length;
  $('summary').textContent = items.length ? `${items.length} saved, ${bad} found in breaches` : '';
  const box = $('cards'); box.replaceChildren();
  if (!list.length) {
    box.append(el('p', { class: 'empty' }, items.length ? 'No logins match your search.' : 'Your vault is empty. Select "Add login" to save your first one.'));
    return;
  }
  list.forEach(i => box.append(card(i)));
}

function card(i) {
  let shown = false;
  const pw = el('span', { class: 'pw' }, MASK);
  const toggle = el('button', { class: 'ghost', onclick: () => {
    shown = !shown; pw.textContent = shown ? (i.password || '(could not decrypt)') : MASK; toggle.textContent = shown ? 'Hide' : 'Show';
  } }, 'Show');
  return el('article', { class: 'card' + (i.is_compromised ? ' card-danger' : '') },
    el('h2', {}, i.title),
    el('a', { class: 'url', href: safeHref(i.url), target: '_blank', rel: 'noopener noreferrer' }, i.url),
    el('p', { class: 'user' }, i.username),
    el('div', { class: 'row pwrow' }, pw, toggle),
    i.is_compromised
? el('p', { class: 'badge' }, `\u26A0\uFE0F Found in ${i.breach_count.toLocaleString()} data breaches!`)
      : i.last_checked ? el('p', { class: 'ok' }, 'Not found in known breaches') : null,
    el('div', { class: 'row actions' },
      el('button', { onclick: () => navigator.clipboard.writeText(i.password).then(() => toast('Password copied')) }, 'Copy'),
      el('button', { onclick: () => openModal(i) }, 'Edit'),
      el('button', { onclick: async () => {
        if (!confirm(`Delete "${i.title}"? This cannot be undone.`)) return;
        try { await api.remove(i.id); await loadVault(); toast('Login deleted'); } catch (e) { handleError(e); }
      } }, 'Delete')));
}

// ---------- add / edit ----------
function openModal(item) {
  $('modal-title').textContent = item ? 'Edit login' : 'Add login';
  $('f-id').value = item?.id ?? '';
  $('f-title').value = item?.title ?? '';
  $('f-url').value = item?.url ?? '';
  $('f-username').value = item?.username ?? '';
  $('f-password').value = item?.password ?? '';
  $('f-password').type = 'password'; $('f-show').textContent = 'Show';
  $('modal').hidden = false; $('f-title').focus();
}
const closeModal = () => ($('modal').hidden = true);

async function saveLogin(e) {
  e.preventDefault();
  const id = $('f-id').value;
  const password = $('f-password').value;
  const btn = $('f-save'); btn.disabled = true; btn.textContent = 'Checking and saving...';
  try {
    const body = {
      title: $('f-title').value.trim(), url: $('f-url').value.trim(), username: $('f-username').value.trim(),
      encrypted_password: await encrypt(key, password),
    };
    let count = null;
    try { count = await checkPassword(password); }   // k-anonymity check happens BEFORE saving
    catch { toast('Breach check unavailable. Saved without it.'); }
    if (count !== null) { body.is_compromised = count > 0; body.breach_count = count; }
    if (id) await api.update(id, body); else await api.create(body);
    closeModal(); await loadVault();
    if (count > 0) toast(`Warning: this password appeared in ${count.toLocaleString()} breaches.`);
  } catch (err) { handleError(err); }
  finally { btn.disabled = false; btn.textContent = 'Save login'; }
}

// ---------- audit ----------
async function audit() {
  const btn = $('btn-audit'); btn.disabled = true;
  let n = 0;
  try {
    for (const i of items) {
      if (i.broken) continue;
      btn.textContent = `Checking ${++n} of ${items.length}`;
      try {
        const count = await checkPassword(i.password);
        await api.setBreach(i.id, count > 0, count);
        Object.assign(i, { is_compromised: count > 0, breach_count: count, last_checked: new Date().toISOString() });
      } catch (err) { if (err.status === 401) return handleError(err); }
      await new Promise(r => setTimeout(r, 150));  // be polite to the HIBP API
    }
    render();
    toast(`Audit complete: ${items.filter(i => i.is_compromised).length} compromised.`);
  } finally { btn.disabled = false; btn.textContent = 'Run breach audit'; }
}

// ---------- wiring ----------
$('btn-login').addEventListener('click', () => authenticate('login'));
$('btn-register').addEventListener('click', () => authenticate('register'));
$('auth-master').addEventListener('keydown', e => e.key === 'Enter' && authenticate('login'));
$('btn-lock').addEventListener('click', () => lock());
$('btn-add').addEventListener('click', () => openModal(null));
$('btn-audit').addEventListener('click', audit);
$('search').addEventListener('input', render);
$('form').addEventListener('submit', saveLogin);
$('f-cancel').addEventListener('click', closeModal);
$('f-gen').addEventListener('click', () => { $('f-password').value = generatePassword(20); $('f-password').type = 'text'; $('f-show').textContent = 'Hide'; });
$('f-show').addEventListener('click', () => {
  const f = $('f-password'); const hide = f.type === 'text';
  f.type = hide ? 'password' : 'text'; $('f-show').textContent = hide ? 'Show' : 'Hide';
});

(async () => {
  const { token, encKey } = await session.get();
  if (token && encKey) { key = await importKey(encKey); show('vault'); await loadVault(); }
  else show('auth');
})();
