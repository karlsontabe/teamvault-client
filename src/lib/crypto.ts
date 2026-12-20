// Chiffrement côté navigateur : AES-256-GCM via la Web Crypto API.
// La clé du coffre ne quitte jamais le navigateur (elle voyage dans le fragment #k= des liens).

const te = new TextEncoder();
const td = new TextDecoder();

export function toB64u(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromB64u(s: string): Uint8Array<ArrayBuffer> {
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));
  const out = new Uint8Array(b.length);
  for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i);
  return out;
}

export async function generateVaultKey(): Promise<CryptoKey> {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
}

export async function exportKey(key: CryptoKey): Promise<string> {
  return toB64u(new Uint8Array(await crypto.subtle.exportKey("raw", key)));
}

export async function importKey(b64u: string): Promise<CryptoKey> {
  const raw = fromB64u(b64u);
  if (raw.length !== 32) throw new Error("Clé invalide");
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

export async function encryptText(key: CryptoKey, plain: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, te.encode(plain)));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv);
  out.set(ct, iv.length);
  return toB64u(out);
}

export async function decryptText(key: CryptoKey, payload: string): Promise<string> {
  const data = fromB64u(payload);
  const iv = data.slice(0, 12);
  const ct = data.slice(12);
  return td.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct));
}

// ---- Valeur d'un secret liée à son libellé (intégrité) ----
// Sans cette liaison, un serveur compromis pourrait échanger les valeurs de deux secrets d'un même coffre : chaque valeur se déchiffre
// seule avec la clé du coffre. En passant le libellé (en clair, côté navigateur) comme « données associées » d'AES-GCM, une valeur ne
// s'ouvre plus que sous SON libellé. Le format reste IV + texte chiffré : seuls les écrivains et lecteurs changent.
// Déploiement en deux temps : 1) tous les lecteurs acceptent les deux formats (essai avec liaison, puis sans : anciens secrets) ;
// 2) quand la ligne de commande est à jour partout, on passe BIND_SECRET_VALUES à true pour que les nouvelles écritures soient liées.
export const BIND_SECRET_VALUES = false;
const bindAad = (label: string) => te.encode(`tv2|${label}`);

export async function encryptSecretValue(key: CryptoKey, plain: string, label: string, bind: boolean = BIND_SECRET_VALUES): Promise<string> {
  if (!bind) return encryptText(key, plain);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: bindAad(label) }, key, te.encode(plain)));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv);
  out.set(ct, iv.length);
  return toB64u(out);
}

/** Ouvre la valeur d'un secret : d'abord liée à son libellé, sinon ancien format (sans liaison). Échoue si la valeur n'appartient pas à ce libellé. */
export async function decryptSecretValue(key: CryptoKey, payload: string, label: string): Promise<string> {
  const data = fromB64u(payload);
  const iv = data.slice(0, 12);
  const ct = data.slice(12);
  try {
    return td.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: bindAad(label) }, key, ct));
  } catch {
    return td.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct));
  }
}

/** Chiffre des octets (fichier) : renvoie IV (12 octets) + texte chiffré, en binaire brut. */
export async function encryptBytes(key: CryptoKey, plain: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plain));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv);
  out.set(ct, iv.length);
  return out;
}

export async function decryptBytes(key: CryptoKey, data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: data.slice(0, 12) }, key, data.slice(12)));
}

export async function sha256Hex(input: string): Promise<string> {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", te.encode(input)));
  return Array.from(h, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Jeton d'accès aléatoire de 256 bits (43 caractères base64url). */
export function randomToken(): string {
  return toB64u(crypto.getRandomValues(new Uint8Array(32)));
}

export const TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;
