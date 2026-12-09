// Format d'un secret AVANT chiffrement. Tout est chiffré ensemble dans value_enc :
// identifiant, URL, notes et catégorie ne sont donc jamais visibles côté serveur.
// Les anciens secrets (simple texte) restent lisibles : ils sont traités comme « secret ».

export type Kind = "secret" | "account";

export interface SecretFields {
  kind: Kind;
  label: string;
  value: string; // valeur du secret, ou mot de passe pour un compte
  username: string;
  url: string;
  notes: string;
  category: string;
  /** Étiquettes libres (« réseau », « prod »…), chiffrées avec le reste. */
  tags: string[];
}

/** Un élément déchiffré du coffre, tel qu'affiché et exporté. */
export interface VaultItem extends SecretFields {
  id: string;
  updatedAt: string;
}

export const EMPTY_FIELDS: SecretFields = {
  kind: "secret",
  label: "",
  value: "",
  username: "",
  url: "",
  notes: "",
  category: "",
  tags: [],
};

export function encodeSecret(f: SecretFields): string {
  return JSON.stringify({ v: 2, k: f.kind, p: f.value, u: f.username, w: f.url, n: f.notes, c: f.category, ...(f.tags.length ? { t: f.tags } : {}) });
}

export function decodeSecret(label: string, payload: string): SecretFields {
  if (payload.startsWith('{"v":2')) {
    try {
      const o = JSON.parse(payload);
      return {
        kind: o.k === "account" ? "account" : "secret",
        label,
        value: String(o.p ?? ""),
        username: String(o.u ?? ""),
        url: String(o.w ?? ""),
        notes: String(o.n ?? ""),
        category: String(o.c ?? ""),
        tags: Array.isArray(o.t) ? normalizeTags(o.t.map(String).join(",")) : [],
      };
    } catch {}
  }
  return { ...EMPTY_FIELDS, label, value: payload };
}

/** Étiquettes saisies « réseau, site-paris, #prod » : sans « # », 30 caractères au plus, sans doublon (casse ignorée), 10 au plus. */
export function normalizeTags(raw: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(",")) {
    const t = part.trim().replace(/^#+/, "").replace(/\s+/g, " ").slice(0, 30).trim();
    if (!t || seen.has(t.toLowerCase())) continue;
    seen.add(t.toLowerCase());
    out.push(t);
    if (out.length === 10) break;
  }
  return out;
}

/** Lien cliquable uniquement pour http(s) : jamais javascript: ou data:. */
export function safeUrl(raw: string): URL | null {
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:/i.test(raw) ? raw : `https://${raw}`);
    return u.protocol === "https:" || u.protocol === "http:" ? u : null;
  } catch {
    return null;
  }
}

const SETS = [
  "abcdefghijkmnopqrstuvwxyz",
  "ABCDEFGHJKLMNPQRSTUVWXYZ",
  "23456789",
  "!@#$%^&*()-_=+[]{}?",
];

function randomInt(max: number): number {
  // Tirage uniforme sans biais de modulo.
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  do crypto.getRandomValues(buf);
  while (buf[0] >= limit);
  return buf[0] % max;
}

/** Mot de passe aléatoire fort, avec au moins un caractère de chaque famille. */
export function generatePassword(length = 24): string {
  const all = SETS.join("");
  for (;;) {
    let out = "";
    for (let i = 0; i < length; i++) out += all[randomInt(all.length)];
    if (SETS.every((s) => [...s].some((c) => out.includes(c)))) return out;
  }
}
