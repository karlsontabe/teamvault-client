import { fromB64u, toB64u } from "./crypto";

// Phrase de passe optionnelle sur un lien de partage. Au lieu de « #k=<clé du coffre> », le lien contient
// « #p=v2.<sel>.<clé chiffrée> » : la clé du coffre est chiffrée (AES-256-GCM) par une clé dérivée de la phrase (PBKDF2, 600 000 itérations).
// Les liens créés avant (« #p=<sel>.<clé chiffrée> », 300 000 itérations) restent lisibles : le préfixe « v2. » dit quelle version lire.
// Argon2id n'est pas utilisé ici : la ligne de commande (un seul fichier, sans dépendance) doit pouvoir ouvrir ces liens aussi.
// Le destinataire a donc besoin du lien ET de la phrase, transmise par un autre canal. Le serveur ne voit ni l'un ni l'autre.
// Limite : quelqu'un qui obtient le lien peut tester des phrases hors ligne ; une phrase solide est donc exigée.

export const LINK_PBKDF2_ITERATIONS = 600_000;
const LEGACY_LINK_PBKDF2_ITERATIONS = 300_000;

const te = new TextEncoder();

async function phraseKey(phrase: string, salt: Uint8Array<ArrayBuffer>, iterations: number): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey("raw", te.encode(phrase.normalize("NFKC")), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/** Valeur du fragment « p » : « v2 », sel (16 o) puis IV + clé du coffre chiffrés, séparés par des points. */
export async function sealKeyWithPhrase(vaultKeyB64: string, phrase: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await phraseKey(phrase, salt, LINK_PBKDF2_ITERATIONS), fromB64u(vaultKeyB64)));
  const blob = new Uint8Array(12 + ct.length);
  blob.set(iv);
  blob.set(ct, 12);
  return `v2.${toB64u(salt)}.${toB64u(blob)}`;
}

/** Retrouve la clé du coffre (base64url). Lève une erreur si la phrase est fausse. */
export async function openKeyWithPhrase(sealed: string, phrase: string): Promise<string> {
  const parts = sealed.split(".");
  const v2 = parts.length === 3 && parts[0] === "v2";
  const [s, b] = v2 ? [parts[1], parts[2]] : parts.length === 2 ? parts : [];
  if (!s || !b) throw new Error("Lien invalide");
  const blob = fromB64u(b);
  const raw = await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.slice(0, 12) }, await phraseKey(phrase, fromB64u(s), v2 ? LINK_PBKDF2_ITERATIONS : LEGACY_LINK_PBKDF2_ITERATIONS), blob.slice(12));
  return toB64u(new Uint8Array(raw));
}

/** Fragment d'un lien : clé directe (k), ou clé protégée par une phrase (p). */
export function readFragment(hash: string): { k: string } | { p: string } | null {
  const k = /[#&]k=([A-Za-z0-9_-]+)/.exec(hash)?.[1];
  if (k) return { k };
  const p = /[#&]p=((?:v2\.)?[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)/.exec(hash)?.[1];
  return p ? { p } : null;
}
