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

/** Toutes les clés de coffres mémorisées dans ce navigateur (identifiant du coffre -> clé). */
export function listKeys(): Record<string, string> {
  const out: Record<string, string> = {};
  try {
    for (let i = 0; i < localStorage.length; i++) {
      const name = localStorage.key(i);
      if (!name || !name.startsWith(prefix)) continue;
      const v = localStorage.getItem(name);
      if (v) out[name.slice(prefix.length)] = v;
    }
  } catch {}
  return out;
}
