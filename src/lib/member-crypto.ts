// Chiffrement des comptes membres : navigateur uniquement (Web Crypto), aucune dépendance au DOM (testable sous Node).
//
// Chaque membre possède :
//  - une paire de clés ECDH P-256 (toujours) ;
//  - depuis la v2, une paire ML-KEM-768 post-quantique (voir hybrid-seal.ts), dérivée d'une graine de 64 octets.
// Les clés publiques sont stockées en clair sur le serveur ; les clés privées (PKCS#8 + graine ML-KEM) sont chiffrées dans le
// navigateur (AES-256-GCM) par une clé dérivée de la « phrase de chiffrement » du membre (Argon2id ; les comptes créés avant restent en
// PBKDF2-SHA256 jusqu'à leur prochain déverrouillage, où ils sont migrés). La phrase ne quitte jamais le navigateur : le serveur ne peut
// pas ouvrir la clé privée.
// Pour donner accès à un coffre, un propriétaire ou un administrateur chiffre la clé du coffre pour les clés publiques du membre :
//  - membre v2 : enveloppe hybride ML-KEM-768 + ECDH (résiste à un futur ordinateur quantique) ;
//  - membre d'avant : ECDH éphémère + HKDF + AES-GCM seul. Le compte passe en v2 tout seul à son prochain déverrouillage.
// Seul le membre peut ouvrir l'enveloppe avec ses clés privées.
//
// Clé de récupération : une seconde copie des mêmes clés privées est chiffrée par une clé aléatoire de 160 bits, montrée une seule fois au membre
// (kit de secours) et jamais envoyée. Le serveur ne garde que ce bloc illisible. Si le membre perd sa phrase, la clé de récupération rouvre
// ses clés et lui permet d'en choisir une nouvelle, sans toucher à ses accès. Sans elle ni la phrase, rien n'est récupérable.

import { argon2idAsync } from "@noble/hashes/argon2.js";
import { fromB64u, sha256Hex, toB64u } from "./crypto";
import { PQ_PUBLIC_BYTES, PQ_SEED_BYTES, SEAL_V2, newPqSeed, openHybrid, pqKeysFromSeed, sealHybrid } from "./hybrid-seal";

const te = new TextEncoder();

export const PBKDF2_ITERATIONS = 600_000;
/**
 * Argon2id (RFC 9106) : 32 Mio de mémoire, 3 passes, 1 voie. Au-dessus du minimum OWASP (19 Mio, 2 passes) pour environ 0,6 s
 * sur un ordinateur. Les paramètres sont enregistrés avec la clé : on peut les augmenter plus tard sans casser les comptes.
 */
export const ARGON2_PARAMS = { m: 32768, t: 3, p: 1 } as const;
// Bornes acceptées à la lecture : un serveur compromis ne peut pas faire consommer des gigaoctets au navigateur.
const ARGON2_LIMITS = { mMin: 19456, mMax: 262_144, tMin: 2, tMax: 10, pMin: 1, pMax: 4 };
const WRAP_INFO = te.encode("team-vault/wrap/v1");

/** Contenu chiffré de enc_private : v1 = PKCS#8 seul (commence par 0x30) ; v2 = 0xA2 | graine ML-KEM (64 o) | PKCS#8. */
const PLAIN_V2 = 0xa2;

export interface StoredMemberKeys {
  public_key: string;
  /** Clé publique ML-KEM-768 (base64url, 1 184 octets). Absente (null) tant que le compte n'a pas été migré en v2. */
  pq_public_key?: string | null;
  enc_private: string;
  salt: string;
  /** PBKDF2 : nombre d'itérations. Argon2id : 0 (sans objet, voir kdf_m / kdf_t / kdf_p). */
  iterations: number;
  /** Absent ou « pbkdf2 » pour les comptes créés avant Argon2id. */
  kdf?: "pbkdf2" | "argon2id";
  kdf_m?: number | null;
  kdf_t?: number | null;
  kdf_p?: number | null;
  /** Copie des clés privées chiffrée par la clé de récupération (base64url). Absente (null) tant que le membre n'a pas créé sa clé. */
  recovery_enc?: string | null;
  /** Date de création de la clé de récupération (donnée par le serveur, en lecture). */
  recovery_at?: string | null;
}

type Kdf = { kdf: "pbkdf2"; iterations: number } | { kdf: "argon2id"; m: number; t: number; p: number };
type Bytes = Uint8Array<ArrayBuffer>;

function kdfOf(s: StoredMemberKeys): Kdf {
  if (s.kdf !== "argon2id") return { kdf: "pbkdf2", iterations: s.iterations };
  const { m, t, p } = { m: s.kdf_m ?? 0, t: s.kdf_t ?? 0, p: s.kdf_p ?? 0 };
  const L = ARGON2_LIMITS;
  if (m < L.mMin || m > L.mMax || t < L.tMin || t > L.tMax || p < L.pMin || p > L.pMax) throw new Error("Paramètres de dérivation invalides");
  return { kdf: "argon2id", m, t, p };
}

const ARGON2_STORED = { iterations: 0, kdf: "argon2id", kdf_m: ARGON2_PARAMS.m, kdf_t: ARGON2_PARAMS.t, kdf_p: ARGON2_PARAMS.p } as const;

async function phraseKey(phrase: string, salt: Uint8Array<ArrayBuffer>, kdf: Kdf): Promise<CryptoKey> {
  const secret = te.encode(phrase.normalize("NFKC"));
  if (kdf.kdf === "argon2id") {
    // asyncTick : rend la main au navigateur pendant le calcul, l'écran ne se fige pas.
    const raw = await argon2idAsync(secret, salt, { t: kdf.t, m: kdf.m, p: kdf.p, dkLen: 32, asyncTick: 10 });
    return crypto.subtle.importKey("raw", raw as Uint8Array<ArrayBuffer>, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
  }
  const base = await crypto.subtle.importKey("raw", secret, "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: kdf.iterations },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

// --- Contenu de la clé privée : PKCS#8 (v1) ou graine ML-KEM + PKCS#8 (v2)

function packPlain(pkcs8: Uint8Array, seed: Uint8Array | null): Bytes {
  if (!seed) return Uint8Array.from(pkcs8);
  const out = new Uint8Array(1 + PQ_SEED_BYTES + pkcs8.length);
  out[0] = PLAIN_V2;
  out.set(seed, 1);
  out.set(pkcs8, 1 + PQ_SEED_BYTES);
  return out;
}

function unpackPlain(plain: Uint8Array<ArrayBuffer>): { pkcs8: Bytes; seed: Bytes | null } {
  if (plain[0] !== PLAIN_V2) return { pkcs8: plain, seed: null };
  if (plain.length <= 1 + PQ_SEED_BYTES) throw new Error("Clé privée invalide");
  return { seed: plain.slice(1, 1 + PQ_SEED_BYTES), pkcs8: plain.slice(1 + PQ_SEED_BYTES) };
}

async function encryptPlain(phrase: string, plain: Uint8Array<ArrayBuffer>): Promise<{ enc_private: string; salt: string }> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await phraseKey(phrase, salt, { kdf: "argon2id", ...ARGON2_PARAMS }), plain));
  const blob = new Uint8Array(12 + ct.length);
  blob.set(iv);
  blob.set(ct, 12);
  return { enc_private: toB64u(blob), salt: toB64u(salt) };
}

async function decryptPlain(stored: StoredMemberKeys, phrase: string): Promise<Bytes> {
  const blob = fromB64u(stored.enc_private);
  const key = await phraseKey(phrase, fromB64u(stored.salt), kdfOf(stored));
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.slice(0, 12) }, key, blob.slice(12)));
}

// --- Clés déverrouillées : la clé privée ECDH est un CryptoKey ; la part post-quantique (graine ML-KEM) est rattachée à ce même objet,
// pour que les appelants continuent de ne manipuler qu'une seule « clé privée » (openSealed / unwrapVaultKey choisissent le bon format).
interface PqPart {
  pqSecret: Uint8Array;
  ecPublic: Uint8Array;
}
const pqOf = new WeakMap<CryptoKey, PqPart>();

export interface SessionPq {
  /** Graine ML-KEM (base64url) et clé publique ECDH (base64url) du membre : de quoi remettre la part post-quantique après un rechargement. */
  seedB64: string;
  ecPublicB64: string;
}

function attachPq(key: CryptoKey, pq: SessionPq | null, expectedPqPublicB64?: string | null): CryptoKey {
  if (!pq) return key;
  const keys = pqKeysFromSeed(fromB64u(pq.seedB64));
  // La clé publique ML-KEM stockée sur le serveur doit être celle de la graine : sinon, quelque chose a été modifié.
  if (expectedPqPublicB64 && toB64u(keys.publicKey) !== expectedPqPublicB64) throw new Error("La clé post-quantique ne correspond pas à celle du compte");
  pqOf.set(key, { pqSecret: keys.secretKey, ecPublic: fromB64u(pq.ecPublicB64) });
  return key;
}

async function importPrivate(pkcs8: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  return crypto.subtle.importKey("pkcs8", pkcs8, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
}

export interface Unlocked {
  privateKey: CryptoKey;
  /** PKCS#8 de la clé ECDH, pour le cache de session. */
  pkcs8B64: string;
  /** Part post-quantique pour le cache de session (null si le compte n'est pas encore en v2). */
  pq: SessionPq | null;
}

// --- Clé de récupération : 20 octets aléatoires, écrits en base 32 (alphabet de Crockford : sans I, L, O, U) par groupes de 4 caractères.

const B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
export const RECOVERY_BYTES = 20;
const RECOVERY_INFO = te.encode("team-vault/recovery/v1");
const RECOVERY_VERSION = 1;

function b32encode(bytes: Uint8Array): string {
  let bits = 0, value = 0, out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
    value &= (1 << bits) - 1;
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

/** Une clé de récupération neuve, lisible : « XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX ». */
export function newRecoveryKey(): string {
  return b32encode(crypto.getRandomValues(new Uint8Array(RECOVERY_BYTES))).replace(/(.{4})(?=.)/g, "$1-");
}

/** Lit une clé de récupération saisie à la main : majuscules ou minuscules, tirets et espaces facultatifs, « O » lu comme 0, « I » et « L » comme 1. */
export function parseRecoveryKey(text: string): Bytes | null {
  const s = text.toUpperCase().replace(/[\s-]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  if (s.length !== Math.ceil((RECOVERY_BYTES * 8) / 5) || [...s].some((c) => !B32.includes(c))) return null;
  let bits = 0, value = 0;
  const out: number[] = [];
  for (const c of s) {
    value = (value << 5) | B32.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
      value &= (1 << bits) - 1;
    }
  }
  return out.length === RECOVERY_BYTES ? new Uint8Array(out) : null;
}

async function recoveryAesKey(raw: Bytes): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey("raw", raw, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: te.encode("team-vault/recovery/salt"), info: RECOVERY_INFO },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/** Chiffre le contenu de la clé privée (celui de enc_private) avec la clé de récupération : version (1 o) | IV (12 o) | texte chiffré. */
async function recoveryEncrypt(plain: Bytes, raw: Bytes): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: RECOVERY_INFO }, await recoveryAesKey(raw), plain));
  const out = new Uint8Array(1 + 12 + ct.length);
  out[0] = RECOVERY_VERSION;
  out.set(iv, 1);
  out.set(ct, 13);
  return toB64u(out);
}

async function recoveryDecrypt(blobB64: string, raw: Bytes): Promise<Bytes> {
  const data = fromB64u(blobB64);
  if (data[0] !== RECOVERY_VERSION || data.length < 1 + 12 + 16) throw new Error("Bloc de récupération invalide");
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: data.slice(1, 13), additionalData: RECOVERY_INFO }, await recoveryAesKey(raw), data.slice(13)));
}

/** Crée la clé de récupération d'un compte existant (phrase en main) : renvoie la clé à montrer UNE fois et le bloc à enregistrer côté serveur. */
export async function createRecovery(stored: StoredMemberKeys, phrase: string): Promise<{ recoveryKey: string; recovery_enc: string }> {
  const plain = await decryptPlain(stored, phrase);
  const recoveryKey = newRecoveryKey();
  return { recoveryKey, recovery_enc: await recoveryEncrypt(plain, parseRecoveryKey(recoveryKey)!) };
}

/**
 * Phrase perdue : rouvre les clés avec la clé de récupération et les rechiffre sous une NOUVELLE phrase. Les clés ne changent pas
 * (les accès aux coffres restent valables) et la clé de récupération reste la même. Lève une erreur si la clé est fausse.
 */
export async function recoverMemberKeys(stored: StoredMemberKeys, recoveryText: string, newPhrase: string): Promise<{ stored: StoredMemberKeys } & Unlocked> {
  const raw = parseRecoveryKey(recoveryText);
  if (!raw) throw new Error("Cette clé de récupération n'est pas valide : elle comporte 32 caractères.");
  if (!stored.recovery_enc) throw new Error("Aucune clé de récupération n'a été créée pour ce compte.");
  let plain: Bytes;
  try {
    plain = await recoveryDecrypt(stored.recovery_enc, raw);
  } catch {
    throw new Error("Clé de récupération incorrecte.");
  }
  const { enc_private, salt } = await encryptPlain(newPhrase, plain);
  const next: StoredMemberKeys = { public_key: stored.public_key, pq_public_key: stored.pq_public_key ?? null, enc_private, salt, ...ARGON2_STORED, recovery_enc: stored.recovery_enc };
  const unlocked = await unlockMemberKeys(next, newPhrase);
  return { stored: next, ...unlocked };
}

/** Crée les clés d'un membre (ECDH + ML-KEM-768), les chiffre avec sa phrase, et prépare sa clé de récupération (à montrer une seule fois). */
export async function createMemberKeys(phrase: string): Promise<{ stored: StoredMemberKeys; recoveryKey: string } & Unlocked> {
  const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const seed = newPqSeed();
  const pqPublic = pqKeysFromSeed(seed).publicKey;
  const plain = packPlain(pkcs8, seed);
  const { enc_private, salt } = await encryptPlain(phrase, plain);
  const recoveryKey = newRecoveryKey();
  const recovery_enc = await recoveryEncrypt(plain, parseRecoveryKey(recoveryKey)!);
  const stored: StoredMemberKeys = { public_key: toB64u(pub), pq_public_key: toB64u(pqPublic), enc_private, salt, ...ARGON2_STORED, recovery_enc };
  const pq: SessionPq = { seedB64: toB64u(seed), ecPublicB64: stored.public_key };
  return { stored, recoveryKey, privateKey: attachPq(await importPrivate(pkcs8), pq, stored.pq_public_key), pkcs8B64: toB64u(pkcs8), pq };
}

/** Déchiffre les clés privées avec la phrase. Lève une erreur si la phrase est fausse. */
export async function unlockMemberKeys(stored: StoredMemberKeys, phrase: string): Promise<Unlocked> {
  const { pkcs8, seed } = unpackPlain(await decryptPlain(stored, phrase));
  // Une graine sans clé publique ML-KEM sur le serveur (ou l'inverse) n'est pas un état valide : on ne devine pas.
  if (!!seed !== !!stored.pq_public_key) throw new Error("Clés du compte incohérentes");
  const pq = seed ? { seedB64: toB64u(seed), ecPublicB64: stored.public_key } : null;
  return { privateKey: attachPq(await importPrivate(pkcs8), pq, stored.pq_public_key), pkcs8B64: toB64u(pkcs8), pq };
}

/** Remet la clé privée dans un nouvel onglet depuis le cache de session (PKCS#8, et part post-quantique si le compte est en v2). */
export async function privateFromPkcs8(pkcs8B64: string, pq?: SessionPq | null): Promise<CryptoKey> {
  return attachPq(await importPrivate(fromB64u(pkcs8B64)), pq ?? null);
}

/** Rechiffre les clés privées sous une nouvelle phrase (changement de phrase, ou migration vers Argon2id avec la même phrase). Les clés ne changent pas. */
export async function rewrapMemberKeys(stored: StoredMemberKeys, oldPhrase: string, newPhrase: string): Promise<StoredMemberKeys> {
  const plain = await decryptPlain(stored, oldPhrase); // le contenu (graine ML-KEM comprise) est recopié tel quel
  const { enc_private, salt } = await encryptPlain(newPhrase, plain);
  // Le contenu chiffré ne change pas : la copie de récupération reste valable et suit le compte.
  return { public_key: stored.public_key, pq_public_key: stored.pq_public_key ?? null, enc_private, salt, ...ARGON2_STORED, recovery_enc: stored.recovery_enc };
}

/**
 * Passe un compte d'avant en v2 : ajoute une paire ML-KEM-768 (nouvelle graine, chiffrée avec la même phrase) sans toucher à la clé ECDH.
 * Les coffres déjà partagés restent ouverts (leurs enveloppes ECDH sont intactes) ; les prochains envois seront hybrides.
 * Ne renvoie le nouvel état qu'à enregistrer côté serveur : tant que le serveur ne l'a pas accepté, il ne faut rien changer localement.
 */
export async function upgradeMemberKeys(stored: StoredMemberKeys, phrase: string): Promise<{ stored: StoredMemberKeys; pq: SessionPq }> {
  const { pkcs8, seed } = unpackPlain(await decryptPlain(stored, phrase));
  if (seed || stored.pq_public_key) throw new Error("Ce compte est déjà en version post-quantique");
  const newSeed = newPqSeed();
  const { enc_private, salt } = await encryptPlain(phrase, packPlain(pkcs8, newSeed));
  // Le contenu chiffré change (graine ML-KEM ajoutée) : une ancienne copie de récupération ne le reflèterait plus, on l'efface (null).
  const next: StoredMemberKeys = { public_key: stored.public_key, pq_public_key: toB64u(pqKeysFromSeed(newSeed).publicKey), enc_private, salt, ...ARGON2_STORED, recovery_enc: null };
  return { stored: next, pq: { seedB64: toB64u(newSeed), ecPublicB64: stored.public_key } };
}

async function wrapKeyFrom(shared: ArrayBuffer): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: WRAP_INFO },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/** Chiffre des octets pour une clé publique ECDH (format v1, sans protection post-quantique) : clé éphémère (65 o) + IV + texte chiffré, en base64url. */
export async function sealToPublic(publicB64: string, plain: Uint8Array<ArrayBuffer>): Promise<string> {
  const pub = await crypto.subtle.importKey("raw", fromB64u(publicB64), { name: "ECDH", namedCurve: "P-256" }, false, []);
  const eph = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: pub }, eph.privateKey, 256);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await wrapKeyFrom(shared), plain));
  const ephPub = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
  const out = new Uint8Array(ephPub.length + 12 + ct.length);
  out.set(ephPub);
  out.set(iv, ephPub.length);
  out.set(ct, ephPub.length + 12);
  return toB64u(out);
}

/** Déchiffre ce que sealToPublic ou sealHybrid a produit, avec les clés privées correspondantes (le format se reconnaît à son premier octet). */
export async function openSealed(sealed: string, privateKey: CryptoKey): Promise<Uint8Array<ArrayBuffer>> {
  const data = fromB64u(sealed);
  if (data[0] === SEAL_V2) {
    const pq = pqOf.get(privateKey);
    if (!pq) throw new Error("Cette clé est protégée contre les ordinateurs quantiques : déverrouillez de nouveau vos coffres avec votre phrase.");
    return openHybrid(sealed, { ecPrivate: privateKey, ecPublic: pq.ecPublic, pqSecret: pq.pqSecret });
  }
  if (data.length < 65 + 12 + 16) throw new Error("Message chiffré invalide");
  const ephPub = await crypto.subtle.importKey("raw", data.slice(0, 65), { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: ephPub }, privateKey, 256);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: data.slice(65, 77) }, await wrapKeyFrom(shared), data.slice(77)));
}

/**
 * Chiffre la clé du coffre (base64url) pour un membre. S'il a une clé ML-KEM, l'enveloppe est hybride (post-quantique) ;
 * sinon (compte d'avant, appareil en ligne de commande), ECDH seul.
 */
export function wrapVaultKey(vaultKeyB64: string, memberPublicB64: string, memberPqPublicB64?: string | null): Promise<string> {
  const key = fromB64u(vaultKeyB64);
  if (!memberPqPublicB64) return sealToPublic(memberPublicB64, key);
  const pq = fromB64u(memberPqPublicB64);
  if (pq.length !== PQ_PUBLIC_BYTES) throw new Error("Clé post-quantique du membre invalide");
  return sealHybrid(memberPublicB64, pq, key);
}

/** Retrouve la clé du coffre (base64url) avec la clé privée du membre. */
export async function unwrapVaultKey(wrapped: string, privateKey: CryptoKey): Promise<string> {
  return toB64u(await openSealed(wrapped, privateKey));
}

/** Ce qu'on hache pour l'empreinte : la clé ECDH seule (comptes d'avant) ou ECDH + ML-KEM (comptes v2), pour que l'empreinte couvre les deux. */
const fingerprintInput = (publicB64: string, pqPublicB64?: string | null) => (pqPublicB64 ? `${publicB64}.${pqPublicB64}` : publicB64);

/** Empreinte lisible des clés publiques, à comparer de vive voix avec le membre avant de lui donner accès. */
export async function fingerprint(publicB64: string, pqPublicB64?: string | null): Promise<string> {
  return (await sha256Hex(fingerprintInput(publicB64, pqPublicB64))).slice(0, 20).toUpperCase().replace(/(.{4})(?=.)/g, "$1 ");
}

/** Empreinte compacte (20 caractères hexadécimaux) d'une clé publique : placée dans le lien de demande pour que le client vérifie la clé reçue. */
export async function fingerprintCompact(publicB64: string, pqPublicB64?: string | null): Promise<string> {
  return (await sha256Hex(fingerprintInput(publicB64, pqPublicB64))).slice(0, 20);
}

// --- Sauvegarde des clés de coffres : la liste (coffre -> clé) est chiffrée dans le navigateur par une clé dérivée de la clé privée ECDH du
// membre (PKCS#8). Cette clé privée ne change pas quand on change de phrase ni quand on récupère le compte avec la clé de récupération : la
// sauvegarde reste donc lisible avec la phrase OU avec la clé de récupération. Le serveur ne garde qu'un bloc illisible.

const BACKUP_INFO = te.encode("team-vault/vault-keys-backup/v1");
const BACKUP_VERSION = 1;
const VAULT_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const VAULT_KEY_RE = /^[A-Za-z0-9_-]{43}$/;

async function backupAesKey(pkcs8B64: string): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey("raw", fromB64u(pkcs8B64), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: te.encode("team-vault/vault-keys-backup/salt"), info: BACKUP_INFO },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/** Chiffre la liste des clés de coffres (identifiant -> clé) : version (1 o) | IV (12 o) | texte chiffré, en base64url. */
export async function sealVaultKeys(pkcs8B64: string, keys: Record<string, string>): Promise<string> {
  const clean: Record<string, string> = {};
  for (const [id, k] of Object.entries(keys)) if (VAULT_ID_RE.test(id) && VAULT_KEY_RE.test(k)) clean[id] = k;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: BACKUP_INFO }, await backupAesKey(pkcs8B64), te.encode(JSON.stringify(clean))));
  const out = new Uint8Array(1 + 12 + ct.length);
  out[0] = BACKUP_VERSION;
  out.set(iv, 1);
  out.set(ct, 13);
  return toB64u(out);
}

/** Rouvre la sauvegarde. Lève une erreur si le bloc est altéré ou si la clé privée n'est pas la bonne ; les entrées mal formées sont ignorées. */
export async function openVaultKeys(pkcs8B64: string, blobB64: string): Promise<Record<string, string>> {
  const data = fromB64u(blobB64);
  if (data[0] !== BACKUP_VERSION || data.length < 1 + 12 + 16) throw new Error("Sauvegarde des clés invalide");
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: data.slice(1, 13), additionalData: BACKUP_INFO }, await backupAesKey(pkcs8B64), data.slice(13));
  const parsed: unknown = JSON.parse(new TextDecoder().decode(plain));
  const out: Record<string, string> = {};
  if (parsed && typeof parsed === "object") {
    for (const [id, k] of Object.entries(parsed)) if (VAULT_ID_RE.test(id) && typeof k === "string" && VAULT_KEY_RE.test(k)) out[id] = k;
  }
  return out;
}
