// Minimal GitHub REST client for the PRIVATE data repo (labvault-data).
// The token is never written anywhere in plaintext: it lives in memory while
// unlocked and, only if you opt in, sealed with your passphrase in localStorage.
import { b64, unb64 } from './crypto.js';

const API = 'https://api.github.com';
const te = new TextEncoder();
const td = new TextDecoder();

export const TOKEN_RE = /^(github_pat_[A-Za-z0-9_]{20,255}|ghp_[A-Za-z0-9]{30,255})$/;
const RE = {
  owner: /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/,
  repo: /^[A-Za-z0-9._-]{1,100}$/,
  branch: /^[A-Za-z0-9._\/-]{1,100}$/,
  path: /^[A-Za-z0-9._\/-]{1,200}$/,
};

export function validateConfig(c) {
  const errs = [];
  if (!c || !RE.owner.test(c.owner || '')) errs.push('owner');
  if (!RE.repo.test(c.repo || '')) errs.push('repo');
  if (!RE.branch.test(c.branch || '') || c.branch.includes('..')) errs.push('branch');
  if (!RE.path.test(c.path || '') || c.path.includes('..') || c.path.startsWith('/')) errs.push('path');
  if (!TOKEN_RE.test(c.token || '')) errs.push('token');
  return errs;
}

function repoUrl(c) { return `${API}/repos/${encodeURIComponent(c.owner)}/${encodeURIComponent(c.repo)}`; }
function contentsUrl(c) { return `${repoUrl(c)}/contents/${c.path.split('/').map(encodeURIComponent).join('/')}`; }

async function gh(c, method, url, body, accept = 'application/vnd.github+json') {
  const errs = validateConfig(c);
  if (errs.length) throw new Error('Invalid GitHub settings: ' + errs.join(', '));
  return fetch(url, {
    method,
    headers: {
      'Accept': accept,
      'Authorization': `Bearer ${c.token}`,
      'X-GitHub-Api-Version': '2022-11-28',
      ...(body ? { 'Content-Type': 'application/json' } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
    cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error',
  });
}

function authError(res) {
  if (res.status === 401) return new Error('GitHub token invalid or expired');
  if (res.status === 403) return new Error('GitHub token lacks permission (needs Contents: Read and write on the data repo)');
  return null;
}

// Verifies the token can see the data repo AND that the repo is private.
export async function checkRepo(c) {
  const res = await gh(c, 'GET', repoUrl(c));
  const ae = authError(res); if (ae) throw ae;
  if (res.status === 404) throw new Error(`Token cannot see ${c.owner}/${c.repo} (wrong repo selected on the token, or repo missing)`);
  if (!res.ok) throw new Error(`GitHub repo check failed (${res.status})`);
  const meta = await res.json();
  if (meta.private !== true) throw new Error(`SECURITY STOP: ${c.owner}/${c.repo} is PUBLIC. Make it private before using it.`);
  return meta;
}

// Returns { sha, text } or null if the vault file does not exist yet.
export async function fetchVault(c) {
  const url = `${contentsUrl(c)}?ref=${encodeURIComponent(c.branch)}`;
  const res = await gh(c, 'GET', url);
  const ae = authError(res); if (ae) throw ae;
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`GitHub read failed (${res.status})`);
  const meta = await res.json();
  let text;
  if (meta.content && meta.encoding === 'base64') {
    text = td.decode(unb64(meta.content.replace(/\n/g, '')));
  } else { // files > 1 MB are not inlined
    const raw = await gh(c, 'GET', url, null, 'application/vnd.github.raw+json');
    if (!raw.ok) throw new Error(`GitHub raw read failed (${raw.status})`);
    text = await raw.text();
  }
  return { sha: meta.sha, text };
}

export async function pushVault(c, text, sha) {
  const body = {
    message: `vault update ${new Date().toISOString()}`,
    content: b64(te.encode(text)),
    branch: c.branch,
    ...(sha ? { sha } : {}),
  };
  const res = await gh(c, 'PUT', contentsUrl(c), body);
  const ae = authError(res); if (ae) throw ae;
  if (res.status === 409 || res.status === 422) throw new Error('Conflict: vault changed on GitHub since you loaded it. CONFIG → PULL FROM GITHUB, then redo your edit.');
  if (!res.ok) throw new Error(`GitHub write failed (${res.status})`);
  return (await res.json()).content.sha;
}
