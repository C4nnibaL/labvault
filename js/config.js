// Deployment config — edit these values if you change domain, account or repo names.

// The vault only unlocks on these hostnames (origin lock).
export const CANONICAL_URL = 'https://x0rs3c.hexorsec.io/';
export const ALLOWED_HOSTS = ['x0rs3c.hexorsec.io', 'localhost', '127.0.0.1'];

// PRIVATE repository that stores the encrypted vault. Never point this at the public code repo.
export const DATA_REPO = {
  owner: 'C4nnibaL',
  repo: 'labvault-data',
  branch: 'main',
  path: 'vault.enc',
};
