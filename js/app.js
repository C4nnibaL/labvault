import { h, clear } from './dom.js';
import { renderMarkdown } from './markdown.js';
import { unlockVault, encryptVault, newSession, passphraseStrength, b64, unb64, parseVaultFile, decryptWithKey, sealString, openString } from './crypto.js';
import { TOKEN_RE, checkRepo, fetchVault, pushVault } from './github.js';
import { ALLOWED_HOSTS, CANONICAL_URL, DATA_REPO } from './config.js';

// ---------- anti-framing (frame-ancestors can't be set via <meta> on GitHub Pages) ----------
if (window.top !== window.self) {
  document.documentElement.textContent = '';
  throw new Error('framing blocked');
}

const PRODUCTS = ['FortiGate', 'FortiSASE', 'FortiSwitch', 'FortiAP', 'FortiDLP', 'FortiSIEM',
  'FortiAnalyzer', 'FortiManager', 'FortiAuthenticator', 'FortiClient EMS', 'FortiEDR',
  'FortiWeb', 'FortiMail', 'FortiNAC', 'Other'];
const MAX_FILE = 5 * 1024 * 1024;
const MAX_TOTAL_FILES = 25 * 1024 * 1024;
const CLIP_CLEAR_MS = 30000;

const app = document.getElementById('app');
const toasts = document.getElementById('toasts');

const S = {
  session: null, data: null, token: null, remoteSha: null, dirty: false,
  lastActivity: Date.now(), blobUrls: [], lockTimer: null, warned: false,
};

// ---------- utilities ----------
function toast(msg, kind = 'info', ms = 4000) {
  const t = h('div', { class: `toast ${kind}`, role: 'status', text: msg });
  while (toasts.children.length >= 3) toasts.firstChild.remove(); // keep the stack short
  toasts.append(t);
  setTimeout(() => t.remove(), ms);
}
const uid = () => crypto.randomUUID();
const now = () => new Date().toISOString();
const fmtDate = (s) => s ? new Date(s).toLocaleString() : '—';
const fmtSize = (n) => n > 1048576 ? (n / 1048576).toFixed(1) + ' MB' : Math.ceil(n / 1024) + ' KB';
const safeName = (n) => String(n).replace(/[^\w.\- ]/g, '_').slice(0, 120) || 'file';

function emptyVault() {
  return { v: 2, settings: { autoLockMin: 15 }, labs: [] };
}

function sanitizeVault(d) {
  // Defensive normalisation of decrypted data shape.
  const v = emptyVault();
  if (d && typeof d === 'object') {
    // v1 vaults stored a GitHub token inside settings.github — deliberately dropped here.
    const al = Number(d.settings?.autoLockMin);
    if (al >= 1 && al <= 120) v.settings.autoLockMin = al;
    if (Array.isArray(d.labs)) v.labs = d.labs.filter((l) => l && typeof l.id === 'string').map(normLab);
  }
  return v;
}
function normLab(l) {
  return {
    id: String(l.id), name: str(l.name), product: str(l.product), firmware: str(l.firmware),
    mgmt: str(l.mgmt), tags: Array.isArray(l.tags) ? l.tags.map(str).filter(Boolean) : [],
    creds: Array.isArray(l.creds) ? l.creds.map((c) => ({ label: str(c?.label), user: str(c?.user), secret: str(c?.secret) })) : [],
    notes: str(l.notes),
    files: Array.isArray(l.files) ? l.files.filter((f) => f && typeof f.data === 'string')
      .map((f) => ({ id: str(f.id) || uid(), name: safeName(f.name), type: str(f.type), size: Number(f.size) || 0, data: f.data })) : [],
    created: str(l.created), updated: str(l.updated),
  };
}
const str = (x) => (typeof x === 'string' ? x : '');

function setDirty(v) {
  S.dirty = v;
  const b = document.getElementById('pushBtn');
  if (b) b.classList.toggle('dirty', v);
}

function revokeBlobs() { S.blobUrls.forEach((u) => URL.revokeObjectURL(u)); S.blobUrls = []; }
function blobUrl(bytes, type) {
  const u = URL.createObjectURL(new Blob([bytes], { type }));
  S.blobUrls.push(u);
  return u;
}

async function copySecret(text, what = 'Value') {
  try {
    await navigator.clipboard.writeText(text);
    toast(`${what} copied — clipboard clears in 30s`, 'ok');
    setTimeout(() => navigator.clipboard.writeText('').catch(() => {}), CLIP_CLEAR_MS);
  } catch { toast('Clipboard not available', 'err'); }
}

function sniffImage(bytes) {
  const b = bytes.subarray(0, 12);
  if (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return 'image/png';
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
  if (b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46) return 'image/gif';
  if (b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 && b[8] === 0x57 && b[9] === 0x45) return 'image/webp';
  return null; // SVG etc. deliberately never rendered inline
}

// ---------- auto-lock ----------
function lock(reason) {
  S.session = null; S.data = null; S.token = null;
  revokeBlobs();
  sessionStorage.setItem('lv_lockmsg', reason || '');
  window.removeEventListener('beforeunload', beforeUnload);
  location.hash = '';
  location.reload(); // drop everything from memory
}
function beforeUnload(e) { if (S.dirty) { e.preventDefault(); e.returnValue = ''; } }
function startAutoLock() {
  const bump = () => { S.lastActivity = Date.now(); S.warned = false; };
  ['pointerdown', 'keydown', 'scroll', 'touchstart'].forEach((ev) => addEventListener(ev, bump, { passive: true }));
  S.lockTimer = setInterval(() => {
    const limit = S.data.settings.autoLockMin * 60000;
    const idle = Date.now() - S.lastActivity;
    if (idle > limit) lock('Auto-locked after inactivity' + (S.dirty ? ' — unpushed changes were discarded' : ''));
    else if (idle > limit - 60000 && !S.warned) { S.warned = true; toast('Locking in 60s due to inactivity', 'warn', 8000); }
  }, 5000);
}

// ---------- token storage (opt-in, sealed with the passphrase) ----------
const TOKEN_KEY = 'lv_token_v1';
function storedToken() { try { return localStorage.getItem(TOKEN_KEY); } catch { return null; } }
function storeToken(blob) { try { localStorage.setItem(TOKEN_KEY, blob); return true; } catch { return false; } }
function forgetToken() { try { localStorage.removeItem(TOKEN_KEY); } catch { /* ignore */ } }
const dataCfg = (token) => ({ ...DATA_REPO, token });

// ---------- lock screen ----------
async function showLock() {
  clear(app);
  const msg = sessionStorage.getItem('lv_lockmsg');
  sessionStorage.removeItem('lv_lockmsg');
  let mode = 'unlock';            // 'unlock' | 'create' | 'file'
  let fileText = null;
  let pending = null;             // { token, reseal } once token verified and no vault exists

  const status = h('p', { class: 'status', role: 'status' });
  const pass = h('input', { type: 'password', id: 'pass', autocomplete: 'current-password', placeholder: 'master passphrase', spellcheck: 'false', 'aria-label': 'Master passphrase' });
  const pass2 = h('input', { type: 'password', id: 'pass2', autocomplete: 'new-password', placeholder: 'confirm passphrase', 'aria-label': 'Confirm passphrase' });
  const tok = h('input', { type: 'password', id: 'tok', autocomplete: 'off', spellcheck: 'false', placeholder: 'GitHub token  github_pat_…', 'aria-label': 'GitHub token' });
  const remember = h('input', { type: 'checkbox', id: 'remember' });
  const meter = h('div', { class: 'meter' }, h('span'));
  const fileIn = h('input', { type: 'file', accept: '.enc,application/json', hidden: true });
  const box = h('div', { class: 'lockbox panel' });
  const go = h('button', { class: 'btn primary', type: 'submit', id: 'go' });

  const subs = {
    unlock: '// passphrase + token required',
    create: `// no vault in ${DATA_REPO.repo} yet — create one`,
    file: '// offline backup — read & export only',
  };
  const render = () => {
    clear(box);
    const remembered = !!storedToken();
    go.textContent = mode === 'create' ? 'INITIALISE VAULT' : mode === 'file' ? 'OPEN BACKUP' : 'JACK IN';
    box.append(
      h('h1', { class: 'glitch', 'data-text': 'LAB//VAULT', text: 'LAB//VAULT' }),
      h('p', { class: 'sub', text: subs[mode] }),
      h('form', { onsubmit: (e) => { e.preventDefault(); ({ unlock, create, file: openFile })[mode](); } },
        pass,
        mode === 'create' ? [pass2, meter] : null,
        mode === 'unlock' && !remembered ? [tok,
          h('label', { class: 'check', for: 'remember' }, remember, h('span', { text: 'Remember token on this device (sealed with passphrase)' }))] : null,
        mode === 'unlock' && remembered ? h('p', { class: 'muted small', text: '🔒 token remembered on this device' }) : null,
        go),
      status,
      h('div', { class: 'row small' },
        mode === 'unlock' ? h('button', { class: 'btn ghost', type: 'button', text: 'Open backup file…', onclick: () => fileIn.click() }) : null,
        mode === 'unlock' && remembered ? h('button', { class: 'btn ghost', type: 'button', text: 'Use another token', onclick: () => { forgetToken(); render(); } }) : null,
        mode !== 'unlock' ? h('button', { class: 'btn ghost', type: 'button', text: '← Back', onclick: () => { mode = 'unlock'; fileText = null; pending = null; render(); } }) : null),
      fileIn,
    );
    if (msg && mode === 'unlock') status.textContent = msg;
    pass.focus();
  };

  pass.addEventListener('input', () => {
    if (mode !== 'create') return;
    const s = passphraseStrength(pass.value);
    meter.firstChild.style.width = Math.min(100, s.bits) + '%';
    meter.className = 'meter ' + (s.ok ? 'ok' : 'bad');
    status.textContent = `${s.msg} (~${s.bits} bits)`;
  });

  fileIn.addEventListener('change', async () => {
    const f = fileIn.files[0];
    if (!f) return;
    if (f.size > 120 * 1024 * 1024) return toast('File too large', 'err');
    fileText = await f.text();
    mode = 'file'; render();
    status.textContent = `Loaded ${f.name} — enter its passphrase`;
  });

  const busy = (t) => { go.disabled = true; status.textContent = t; };
  const fail = (m) => {
    pass.value = '';
    status.textContent = m;
    setTimeout(() => { go.disabled = false; }, 1500); // slows manual guessing
    box.classList.remove('shake'); void box.offsetWidth; box.classList.add('shake');
  };

  async function getToken(p) {
    const blob = storedToken();
    if (blob) {
      try { return { token: await openString(blob, p), fromStore: true }; } catch {
        throw new Error('Wrong passphrase (or the remembered token is unreadable — use "Use another token")');
      }
    }
    const t = tok.value.trim();
    if (!TOKEN_RE.test(t)) throw new Error('Enter your fine-grained GitHub token (starts with github_pat_)');
    return { token: t, fromStore: false };
  }

  async function unlock() {
    const p = pass.value;
    if (!p) return fail('Enter your passphrase');
    busy('deriving key…');
    try {
      const { token, fromStore } = await getToken(p);
      busy('contacting GitHub…');
      const cfg = dataCfg(token);
      await checkRepo(cfg);
      const remote = await fetchVault(cfg);
      if (!remote) {
        pending = { token, reseal: fromStore || remember.checked };
        mode = 'create'; pass.value = ''; go.disabled = false; render();
        status.textContent = 'Token OK — no vault yet. Choose a NEW strong passphrase and confirm it.';
        return;
      }
      busy('decrypting…');
      const { data, session } = await unlockVault(remote.text, p);
      if (!fromStore && remember.checked) storeToken(await sealString(token, p));
      pass.value = ''; tok.value = '';
      S.token = token; S.remoteSha = remote.sha;
      enter(sanitizeVault(data), session);
    } catch (e) { fail(e.message); }
  }

  async function create() {
    const s = passphraseStrength(pass.value);
    if (!s.ok) { status.textContent = s.msg; return; }
    if (pass.value !== pass2.value) { status.textContent = 'Passphrases do not match'; return; }
    busy('deriving key…');
    const session = await newSession(pass.value);
    if (pending.reseal) storeToken(await sealString(pending.token, pass.value));
    pass.value = pass2.value = ''; tok.value = '';
    S.token = pending.token; S.remoteSha = null;
    enter(emptyVault(), session);
    setDirty(true);
    await save(); // write the empty vault to the private repo right away
    location.hash = '#/edit/new';
  }

  async function openFile() {
    busy('deriving key…');
    try {
      const { data, session } = await unlockVault(fileText, pass.value);
      pass.value = '';
      S.token = null;
      enter(sanitizeVault(data), session);
      toast('Offline backup opened — changes can only be exported', 'warn', 7000);
    } catch (e) { fail(e.message); }
  }

  app.append(h('div', { class: 'lockwrap' }, box));
  render();
}

// Warn loudly if a vault file is ever published on the public site.
async function checkPublicLeak() {
  try {
    const r = await fetch('vault.enc', { method: 'HEAD', cache: 'no-store', credentials: 'omit' });
    if (r.ok) toast('SECURITY: vault.enc is published on the PUBLIC site. Delete it from the public repo (see README §Cleanup).', 'err', 30000);
  } catch { /* ignore */ }
}

// ---------- main shell ----------
function enter(data, session) {
  S.data = data; S.session = session;
  addEventListener('beforeunload', beforeUnload);
  startAutoLock();
  addEventListener('hashchange', route);
  if (!location.hash || location.hash === '#') location.hash = '#/read';
  route();
  checkPublicLeak();
}

function shell(active, content) {
  clear(app);
  const nav = (href, label) => h('a', { href, class: active === label ? 'on' : '', text: label });
  const gh = !!S.token;
  const push = h('button', { class: 'btn push' + (S.dirty ? ' dirty' : ''), id: 'pushBtn', type: 'button',
    text: gh ? '▲ PUSH' : '⤓ EXPORT', title: gh ? 'Encrypt and commit vault to the private data repo' : 'Download encrypted vault.enc', onclick: save });
  app.append(
    h('header', { class: 'top' },
      h('a', { href: '#/read', class: 'logo glitch', 'data-text': 'LAB//VAULT', text: 'LAB//VAULT' }),
      h('nav', null, nav('#/read', 'READ'), nav('#/edit', 'EDIT'), nav('#/config', 'CONFIG')),
      h('div', { class: 'actions' }, push, h('button', { class: 'btn ghost', type: 'button', text: '⏻ LOCK', onclick: (e) => {
        if (S.dirty && !confirmTwice(e.currentTarget, 'UNSAVED! LOCK?')) return; lock('Locked');
      } }))),
    h('main', null, content),
  );
}

function confirmTwice(btn, label) {
  if (btn.dataset.armed) return true;
  const old = btn.textContent;
  btn.dataset.armed = '1'; btn.textContent = label; btn.classList.add('danger');
  setTimeout(() => { delete btn.dataset.armed; btn.textContent = old; btn.classList.remove('danger'); }, 3000);
  return false;
}

async function save() {
  const btn = document.getElementById('pushBtn');
  if (btn) btn.disabled = true;
  try {
    const text = await encryptVault(S.data, S.session);
    if (S.token) {
      toast('Encrypting & pushing…');
      S.remoteSha = await pushVault(dataCfg(S.token), text, S.remoteSha);
      setDirty(false);
      toast(`Pushed to private repo ${DATA_REPO.repo}`, 'ok', 6000);
    } else {
      h('a', { href: blobUrl(new TextEncoder().encode(text), 'application/octet-stream'), download: 'vault.enc' }).click();
      setDirty(false);
      toast('Encrypted backup downloaded — keep it offline, never in the public repo', 'ok', 8000);
    }
  } catch (e) {
    toast(e.message, 'err', 8000);
  } finally { if (btn) btn.disabled = false; }
}

function route() {
  if (!S.data) return;
  revokeBlobs(); // free previous view's blob URLs before building the new one
  const parts = location.hash.replace(/^#\/?/, '').split('/');
  const [view, id] = parts;
  if (view === 'edit') return id ? viewEditForm(id) : viewEditList();
  if (view === 'config') return viewConfig();
  return viewRead(id);
}

// ---------- READ ----------
let readFilter = { q: '', product: '' };

function viewRead(id) {
  const labs = [...S.data.labs].sort((a, b) => a.name.localeCompare(b.name));
  const list = h('div', { class: 'cards' });
  const detail = h('section', { class: 'detail panel' });
  const q = h('input', { type: 'search', placeholder: '> grep labs, tags, notes…', value: readFilter.q, 'aria-label': 'Search' });
  const prod = h('select', { 'aria-label': 'Product filter' }, h('option', { value: '', text: 'ALL PRODUCTS' }),
    PRODUCTS.map((p) => h('option', { value: p, text: p })));
  prod.value = readFilter.product;

  const fill = () => {
    clear(list);
    const term = readFilter.q.toLowerCase();
    const hits = labs.filter((l) => (!readFilter.product || l.product === readFilter.product) &&
      (!term || [l.name, l.product, l.firmware, l.mgmt, l.notes, ...l.tags].join(' ').toLowerCase().includes(term)));
    if (!hits.length) list.append(h('p', { class: 'muted', text: S.data.labs.length ? 'No matches.' : 'Vault is empty — go to EDIT to add your first lab.' }));
    hits.forEach((l) => list.append(h('a', { href: `#/read/${l.id}`, class: 'card' + (l.id === id ? ' on' : '') },
      h('span', { class: 'badge', text: l.product || '—' }),
      h('strong', { text: l.name || '(unnamed)' }),
      h('span', { class: 'muted', text: [l.firmware, l.tags.map((t) => '#' + t).join(' ')].filter(Boolean).join(' · ') }))));
  };
  q.addEventListener('input', () => { readFilter.q = q.value; fill(); });
  prod.addEventListener('change', () => { readFilter.product = prod.value; fill(); });
  fill();

  const lab = S.data.labs.find((l) => l.id === id);
  if (lab) renderDetail(detail, lab);
  else detail.append(h('div', { class: 'placeholder' }, h('p', { class: 'glitch big', 'data-text': 'SELECT A NODE', text: 'SELECT A NODE' }),
    h('p', { class: 'muted', text: `${S.data.labs.length} lab(s) in vault` })));

  shell('READ', h('div', { class: 'readgrid' + (lab ? ' has-detail' : '') },
    h('aside', { class: 'panel listpane' }, h('div', { class: 'filters' }, q, prod), list), detail));
  if (lab && matchMedia('(max-width: 800px)').matches) detail.scrollIntoView();
}

function renderDetail(el, lab) {
  const mgmtIsUrl = /^https?:\/\//i.test(lab.mgmt);
  el.append(
    h('div', { class: 'dhead' },
      h('a', { href: '#/read', class: 'back btn ghost', text: '← LIST' }),
      h('span', { class: 'badge', text: lab.product || '—' }),
      h('h2', { class: 'glitch', 'data-text': lab.name, text: lab.name }),
      h('a', { href: `#/edit/${lab.id}`, class: 'btn ghost', text: '✎ EDIT' })),
    h('dl', { class: 'meta' },
      h('dt', { text: 'FIRMWARE' }), h('dd', { text: lab.firmware || '—' }),
      h('dt', { text: 'MGMT' }), h('dd', null, lab.mgmt
        ? [mgmtIsUrl ? h('a', { href: lab.mgmt, rel: 'noopener noreferrer', target: '_blank', text: lab.mgmt }) : h('code', { text: lab.mgmt }),
          h('button', { class: 'mini', type: 'button', text: 'copy', onclick: () => copySecret(lab.mgmt, 'Address') })]
        : '—'),
      h('dt', { text: 'TAGS' }), h('dd', null, lab.tags.length ? lab.tags.map((t) => h('span', { class: 'tag', text: '#' + t })) : '—'),
      h('dt', { text: 'UPDATED' }), h('dd', { text: fmtDate(lab.updated) })),
  );

  if (lab.creds.length) {
    el.append(h('h3', { text: '// CREDENTIALS' }), h('div', { class: 'creds' }, lab.creds.map((c) => {
      const val = h('code', { class: 'secret', text: '••••••••••' });
      let shown = false;
      return h('div', { class: 'cred' },
        h('span', { class: 'clabel', text: c.label || 'account' }),
        h('code', { text: c.user || '—' }),
        c.user ? h('button', { class: 'mini', type: 'button', text: 'copy user', onclick: () => copySecret(c.user, 'Username') }) : null,
        val,
        h('button', { class: 'mini', type: 'button', text: 'show', onclick: (e) => {
          const btn = e.currentTarget;
          shown = !shown; val.textContent = shown ? c.secret : '••••••••••'; btn.textContent = shown ? 'hide' : 'show';
          if (shown) setTimeout(() => { if (shown) { shown = false; val.textContent = '••••••••••'; btn.textContent = 'show'; } }, 15000);
        } }),
        h('button', { class: 'mini hot', type: 'button', text: 'copy secret', onclick: () => copySecret(c.secret, 'Secret') }));
    })));
  }

  if (lab.notes.trim()) {
    const md = renderMarkdown(lab.notes);
    md.querySelectorAll('pre.code').forEach((pre) => {
      const code = pre.querySelector('code').textContent;
      pre.append(h('button', { class: 'mini copy', type: 'button', text: 'copy', onclick: () => copySecret(code, 'Snippet') }));
    });
    el.append(h('h3', { text: '// NOTES' }), md);
  }

  if (lab.files.length) {
    const wrap = h('div', { class: 'files' });
    lab.files.forEach((f) => {
      const bytes = unb64(f.data);
      const img = sniffImage(bytes);
      const dl = h('a', { class: 'btn ghost', href: blobUrl(bytes, 'application/octet-stream'), download: safeName(f.name), text: `⤓ ${f.name} (${fmtSize(f.size)})` });
      wrap.append(h('figure', null, img ? h('img', { src: blobUrl(bytes, img), alt: f.name }) : null, dl));
    });
    el.append(h('h3', { text: '// TOPOLOGY & FILES' }), wrap);
  }
}

// ---------- EDIT ----------
function viewEditList() {
  const labs = [...S.data.labs].sort((a, b) => (b.updated || '').localeCompare(a.updated || ''));
  shell('EDIT', h('section', { class: 'panel' },
    h('div', { class: 'row spread' }, h('h2', { text: '// LAB REGISTRY' }), h('a', { href: '#/edit/new', class: 'btn primary', text: '+ NEW LAB' })),
    labs.length ? h('table', { class: 'tbl' },
      h('thead', null, h('tr', null, ['NAME', 'PRODUCT', 'FIRMWARE', 'UPDATED', ''].map((t) => h('th', { text: t })))),
      h('tbody', null, labs.map((l) => h('tr', null,
        h('td', null, h('a', { href: `#/edit/${l.id}`, text: l.name || '(unnamed)' })),
        h('td', { text: l.product }), h('td', { text: l.firmware }), h('td', { text: fmtDate(l.updated) }),
        h('td', null, h('a', { href: `#/read/${l.id}`, class: 'mini', text: 'view' }))))))
      : h('p', { class: 'muted', text: 'No labs yet.' })));
}

function viewEditForm(id) {
  const isNew = id === 'new';
  const src = isNew ? normLab({ id: uid(), product: 'FortiGate' }) : S.data.labs.find((l) => l.id === id);
  if (!src) { location.hash = '#/edit'; return; }
  const lab = structuredClone(src); // edit a copy until SAVE ENTRY

  const field = (label, input) => h('label', { class: 'field' }, h('span', { text: label }), input);
  const name = h('input', { type: 'text', value: lab.name, maxlength: 120, required: true, autocomplete: 'off' });
  const product = h('select', null, PRODUCTS.map((p) => h('option', { value: p, text: p })));
  product.value = lab.product || 'Other';
  const firmware = h('input', { type: 'text', value: lab.firmware, maxlength: 60, placeholder: 'e.g. 7.6.1 build 3457', autocomplete: 'off' });
  const mgmt = h('input', { type: 'text', value: lab.mgmt, maxlength: 300, placeholder: 'https://10.0.0.1:8443 or 192.168.1.99', autocomplete: 'off' });
  const tags = h('input', { type: 'text', value: lab.tags.join(', '), maxlength: 300, placeholder: 'sdwan, ztna, lab-cl', autocomplete: 'off' });
  const notes = h('textarea', { rows: 14, spellcheck: 'false', placeholder: '## Topology\n- port1 → WAN\n\n```\nconfig system interface\n```', value: lab.notes });
  const preview = h('div', { class: 'preview panel', hidden: true });
  const credBox = h('div', { class: 'credlist' });
  const fileBox = h('div', { class: 'filelist' });
  const fileIn = h('input', { type: 'file', multiple: true, accept: 'image/png,image/jpeg,image/gif,image/webp,.conf,.txt,.cfg,.pdf,.zip,.drawio,.vsdx,.json,.yaml,.yml' });

  const drawCreds = () => {
    clear(credBox);
    lab.creds.forEach((c, i) => {
      const sec = h('input', { type: 'password', value: c.secret, placeholder: 'password / API key', autocomplete: 'new-password', 'aria-label': 'Secret' });
      credBox.append(h('div', { class: 'credrow' },
        h('input', { type: 'text', value: c.label, placeholder: 'label (admin, API, RADIUS…)', oninput: (e) => { c.label = e.target.value; } }),
        h('input', { type: 'text', value: c.user, placeholder: 'username', autocomplete: 'off', oninput: (e) => { c.user = e.target.value; } }),
        sec,
        h('button', { class: 'mini', type: 'button', text: 'eye', onclick: () => { sec.type = sec.type === 'password' ? 'text' : 'password'; } }),
        h('button', { class: 'mini', type: 'button', text: 'gen', title: 'Generate random 24-char secret', onclick: () => { sec.value = c.secret = genSecret(); sec.type = 'text'; } }),
        h('button', { class: 'mini danger', type: 'button', text: '✕', onclick: () => { lab.creds.splice(i, 1); drawCreds(); } })));
      sec.addEventListener('input', () => { c.secret = sec.value; });
    });
  };
  const drawFiles = () => {
    clear(fileBox);
    lab.files.forEach((f, i) => fileBox.append(h('div', { class: 'filerow' },
      h('span', { text: `${f.name} · ${fmtSize(f.size)}` }),
      h('button', { class: 'mini danger', type: 'button', text: '✕', onclick: () => { lab.files.splice(i, 1); drawFiles(); } }))));
  };
  fileIn.addEventListener('change', async () => {
    const used = () => S.data.labs.concat(isNew ? [lab] : []).flatMap((l) => (l.id === lab.id ? lab.files : l.files)).reduce((a, f) => a + f.size, 0);
    for (const f of fileIn.files) {
      if (f.size > MAX_FILE) { toast(`${f.name}: over 5 MB limit`, 'err'); continue; }
      if (used() + f.size > MAX_TOTAL_FILES) { toast('Vault attachment budget (25 MB) reached', 'err'); break; }
      const bytes = new Uint8Array(await f.arrayBuffer());
      lab.files.push({ id: uid(), name: safeName(f.name), type: f.type || 'application/octet-stream', size: f.size, data: b64(bytes) });
    }
    fileIn.value = '';
    drawFiles();
  });
  drawCreds(); drawFiles();

  const commit = () => {
    if (!name.value.trim()) { toast('Name is required', 'err'); name.focus(); return; }
    Object.assign(lab, {
      name: name.value.trim(), product: product.value, firmware: firmware.value.trim(), mgmt: mgmt.value.trim(),
      tags: [...new Set(tags.value.split(',').map((t) => t.trim().toLowerCase().replace(/[^\w-]/g, '')).filter(Boolean))],
      notes: notes.value, updated: now(), created: lab.created || now(),
    });
    lab.creds = lab.creds.filter((c) => c.label || c.user || c.secret);
    const idx = S.data.labs.findIndex((l) => l.id === lab.id);
    if (idx >= 0) S.data.labs[idx] = lab; else S.data.labs.push(lab);
    setDirty(true);
    toast('Entry saved in memory — PUSH to persist', 'ok');
    location.hash = `#/read/${lab.id}`;
  };
  const del = (e) => {
    if (!confirmTwice(e.currentTarget, 'CONFIRM DELETE')) return;
    S.data.labs = S.data.labs.filter((l) => l.id !== lab.id);
    setDirty(true); toast('Lab deleted — PUSH to persist', 'warn');
    location.hash = '#/edit';
  };

  shell('EDIT', h('form', { class: 'panel editform', onsubmit: (e) => { e.preventDefault(); commit(); } },
    h('div', { class: 'row spread' }, h('h2', { text: isNew ? '// NEW LAB' : '// EDIT LAB' }), h('a', { href: '#/edit', class: 'btn ghost', text: '← BACK' })),
    h('div', { class: 'grid2' },
      field('LAB NAME *', name), field('PRODUCT', product),
      field('FIRMWARE', firmware), field('MGMT URL / IP', mgmt)),
    field('TAGS (comma separated)', tags),
    h('h3', { text: '// CREDENTIALS (encrypted)' }), credBox,
    h('button', { class: 'btn ghost', type: 'button', text: '+ add credential', onclick: () => { lab.creds.push({ label: '', user: '', secret: '' }); drawCreds(); } }),
    h('div', { class: 'row spread' }, h('h3', { text: '// NOTES (markdown)' }),
      h('button', { class: 'mini', type: 'button', text: 'preview', onclick: () => {
        preview.hidden = !preview.hidden; clear(preview); if (!preview.hidden) preview.append(renderMarkdown(notes.value));
      } })),
    notes, preview,
    h('h3', { text: '// TOPOLOGY & FILES (max 5 MB each)' }), fileBox, fileIn,
    h('div', { class: 'row spread formfoot' },
      isNew ? h('span') : h('button', { class: 'btn danger', type: 'button', text: 'DELETE LAB', onclick: del }),
      h('button', { class: 'btn primary', type: 'submit', text: 'SAVE ENTRY' }))));
  name.focus();
}

function genSecret() {
  const cs = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+';
  const out = [];
  const buf = new Uint32Array(24);
  crypto.getRandomValues(buf);
  for (const n of buf) out.push(cs[n % cs.length]); // 70-char set; modulo bias negligible for 2^32
  return out.join('');
}

// ---------- CONFIG ----------
function viewConfig() {
  const field = (label, input) => h('label', { class: 'field' }, h('span', { text: label }), input);
  const auto = h('input', { type: 'number', value: String(S.data.settings.autoLockMin), inputmode: 'numeric', 'aria-label': 'Auto-lock minutes' });
  const np1 = h('input', { type: 'password', placeholder: 'new passphrase', autocomplete: 'new-password' });
  const np2 = h('input', { type: 'password', placeholder: 'confirm', autocomplete: 'new-password' });
  const newTok = h('input', { type: 'password', placeholder: 'new token  github_pat_…', autocomplete: 'off', spellcheck: 'false' });
  const remPass = h('input', { type: 'password', placeholder: 'current passphrase', autocomplete: 'current-password' });
  const remembered = !!storedToken();

  const verifyPassphrase = async (p) => {
    const probe = await encryptVault({ probe: 1 }, S.session);
    await unlockVault(probe, p); // throws if p is not the current passphrase
  };

  shell('CONFIG', h('div', { class: 'stack' },
    h('section', { class: 'panel' },
      h('h2', { text: '// DATA UPLINK (private repo)' }),
      h('dl', { class: 'meta' },
        h('dt', { text: 'REPO' }), h('dd', null, h('code', { text: `${DATA_REPO.owner}/${DATA_REPO.repo}` })),
        h('dt', { text: 'FILE' }), h('dd', null, h('code', { text: `${DATA_REPO.branch}:${DATA_REPO.path}` })),
        h('dt', { text: 'SESSION TOKEN' }), h('dd', { text: S.token ? 'loaded (memory only)' : 'none — offline backup mode' }),
        h('dt', { text: 'THIS DEVICE' }), h('dd', { text: remembered ? 'token remembered (sealed with passphrase)' : 'token not stored' })),
      h('p', { class: 'muted', text: 'Repo names are set in js/config.js. The token must be fine-grained, scoped ONLY to the data repo, with Contents: Read and write.' }),
      h('div', { class: 'row' },
        h('button', { class: 'btn ghost', type: 'button', text: 'TEST CONNECTION', disabled: !S.token, onclick: async () => {
          try {
            await checkRepo(dataCfg(S.token));
            const r = await fetchVault(dataCfg(S.token));
            toast(r ? 'OK — private repo reachable, vault found' : 'OK — private repo reachable, no vault yet', 'ok', 6000);
          } catch (e) { toast(e.message, 'err', 8000); }
        } })),
      h('h3', { text: '// REPLACE TOKEN' }),
      h('div', { class: 'row' }, newTok,
        h('button', { class: 'btn ghost', type: 'button', text: 'USE NEW TOKEN', onclick: async () => {
          const t = newTok.value.trim();
          if (!TOKEN_RE.test(t)) return toast('Not a valid GitHub token', 'err');
          try {
            await checkRepo(dataCfg(t));
            S.token = t; newTok.value = '';
            if (storedToken()) { forgetToken(); toast('New token active. Old remembered token cleared — use REMEMBER to store the new one.', 'ok', 8000); }
            else toast('New token active for this session', 'ok');
            viewConfig();
          } catch (e) { toast(e.message, 'err', 8000); }
        } })),
      h('h3', { text: '// THIS DEVICE' }),
      h('p', { class: 'muted', text: 'Remembering seals the token with your passphrase in this browser. Convenient on your own PC; never on shared machines.' }),
      h('div', { class: 'row' }, remPass,
        h('button', { class: 'btn ghost', type: 'button', text: 'REMEMBER TOKEN', disabled: !S.token, onclick: async () => {
          try {
            await verifyPassphrase(remPass.value);
            storeToken(await sealString(S.token, remPass.value)); remPass.value = '';
            toast('Token remembered on this device', 'ok'); viewConfig();
          } catch { toast('Wrong passphrase', 'err'); }
        } }),
        h('button', { class: 'btn danger', type: 'button', text: 'FORGET TOKEN', disabled: !remembered, onclick: () => {
          forgetToken(); toast('Token removed from this device', 'ok'); viewConfig();
        } }))),
    h('section', { class: 'panel' },
      h('h2', { text: '// SESSION' }),
      field('AUTO-LOCK (minutes, 1–120)', auto),
      h('button', { class: 'btn ghost', type: 'button', text: 'APPLY', onclick: () => {
        const n = Math.round(Number(auto.value));
        if (!(n >= 1 && n <= 120)) return toast('1–120 minutes', 'err');
        S.data.settings.autoLockMin = n; setDirty(true); toast('Auto-lock updated — PUSH to persist', 'ok');
      } })),
    h('section', { class: 'panel' },
      h('h2', { text: '// ROTATE PASSPHRASE' }),
      h('p', { class: 'muted', text: 'Re-encrypts with a new salt and key. Older commits in the private repo history stay encrypted under the OLD passphrase.' }),
      h('div', { class: 'grid2' }, np1, np2),
      h('button', { class: 'btn ghost', type: 'button', text: 'ROTATE', onclick: async () => {
        const s = passphraseStrength(np1.value);
        if (!s.ok) return toast(s.msg, 'err');
        if (np1.value !== np2.value) return toast('Passphrases do not match', 'err');
        S.session = await newSession(np1.value);
        if (storedToken()) { if (S.token) storeToken(await sealString(S.token, np1.value)); else forgetToken(); }
        np1.value = np2.value = '';
        setDirty(true); toast('Passphrase rotated — PUSH to persist', 'ok', 6000);
      } })),
    h('section', { class: 'panel' },
      h('h2', { text: '// BACKUP' }),
      h('p', { class: 'muted', text: 'Keep the downloaded file offline (e.g. encrypted USB). It opens with "Open backup file…" on the lock screen.' }),
      h('div', { class: 'row' },
        h('button', { class: 'btn ghost', type: 'button', text: '⤓ DOWNLOAD ENCRYPTED vault.enc', onclick: async () => {
          const text = await encryptVault(S.data, S.session);
          h('a', { href: blobUrl(new TextEncoder().encode(text), 'application/octet-stream'), download: 'vault.enc' }).click();
        } }),
        h('button', { class: 'btn ghost', type: 'button', text: '⟳ PULL FROM GITHUB', disabled: !S.token, onclick: async () => {
          try {
            const r = await fetchVault(dataCfg(S.token));
            if (!r) return toast('No remote vault yet', 'warn');
            const d = await decryptWithKey(parseVaultFile(r.text), S.session.key);
            S.data = sanitizeVault(d); S.remoteSha = r.sha; setDirty(false);
            toast('Pulled latest vault', 'ok'); route();
          } catch (e) { toast(e.message.includes('passphrase') ? 'Remote uses a different passphrase — lock and unlock again' : e.message, 'err', 7000); }
        } })))));
}

// ---------- boot ----------
function wrongOrigin() {
  const local = location.hostname === 'localhost' || location.hostname === '127.0.0.1';
  return !ALLOWED_HOSTS.includes(location.hostname) || (!local && location.protocol !== 'https:');
}
if (wrongOrigin()) {
  app.append(h('div', { class: 'lockwrap' }, h('div', { class: 'lockbox panel' },
    h('h1', { class: 'glitch', 'data-text': 'LAB//VAULT', text: 'LAB//VAULT' }),
    h('p', { class: 'sub', text: '// untrusted origin — vault disabled' }),
    h('p', { class: 'status', text: `This vault only unlocks at its own isolated origin. You are on ${location.origin}.` }),
    h('a', { class: 'btn primary', href: CANONICAL_URL, text: 'GO TO SECURE ORIGIN' }))));
} else {
  showLock();
}
