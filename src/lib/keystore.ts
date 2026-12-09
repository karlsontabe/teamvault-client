// Mémorise la clé de chaque coffre dans ce navigateur uniquement.
const prefix = "tv:key:";

export function saveKey(vaultId: string, key: string) {
  try {
    localStorage.setItem(prefix + vaultId, key);
  } catch {}
}

export function loadKey(vaultId: string): string | null {
  try {
    return localStorage.getItem(prefix + vaultId);
  } catch {
    return null;
  }
}

export function forgetKey(vaultId: string) {
  try {
    localStorage.removeItem(prefix + vaultId);
  } catch {}
}

/** Lit la clé dans le fragment d'URL (#k=...). */
export function keyFromHash(): string | null {
  const m = /[#&]k=([A-Za-z0-9_-]+)/.exec(window.location.hash);
  return m ? m[1] : null;
}
