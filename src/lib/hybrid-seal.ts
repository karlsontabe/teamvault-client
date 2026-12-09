// Enveloppe « hybride » post-quantique : ML-KEM-768 (FIPS 203) + ECDH P-256, combinés par HKDF-SHA-256.
//
// Pourquoi : l'ECDH seul tomberait devant un ordinateur quantique (algorithme de Shor). Quelqu'un qui copierait aujourd'hui les clés de
// coffre « emballées » stockées sur le serveur pourrait les ouvrir plus tard (« stocker maintenant, déchiffrer plus tard »). Avec les deux
// mécanismes, il faut casser LES DEUX pour ouvrir l'enveloppe : si l'un a un défaut un jour, l'autre protège encore.
//
// Format (base64url) : 0x02 | clé éphémère ECDH (65 o) | chiffré ML-KEM (1088 o) | IV (12 o) | AES-256-GCM(texte, 16 o d'authentification).
// Les enveloppes d'avant (ECDH seul, voir member-crypto.ts) commencent par 0x04 (point non compressé) : l'octet de version les distingue.
//
// Le combineur n'est pas inventé : c'est la construction classique des KEM hybrides (secret ML-KEM puis secret ECDH, passés à HKDF avec
// toute la transcription : clés éphémère et publiques, chiffré ML-KEM). La transcription est aussi authentifiée par AES-GCM (AAD).
// Navigateur et Node : Web Crypto pour ECDH, HKDF et AES ; @noble/post-quantum pour ML-KEM (pas d'ML-KEM dans Web Crypto).

import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { fromB64u, toB64u } from "./crypto";

const te = new TextEncoder();
const LABEL = te.encode("team-vault/seal/v2/mlkem768+p256");

export const SEAL_V2 = 0x02;
export const EC_PUBLIC_BYTES = 65;
export const PQ_PUBLIC_BYTES = ml_kem768.lengths.publicKey!; // 1184
export const PQ_SEED_BYTES = ml_kem768.lengths.seed!; // 64
const KEM_CT_BYTES = ml_kem768.lengths.cipherText!; // 1088
const IV_BYTES = 12;
const TAG_BYTES = 16;
const HEADER_BYTES = 1 + EC_PUBLIC_BYTES + KEM_CT_BYTES;

type Bytes = Uint8Array<ArrayBuffer>;

/** Clés d'un membre, côté déverrouillé : de quoi ouvrir une enveloppe hybride. */
export interface HybridKeys {
  ecPrivate: CryptoKey;
  /** Clé publique ECDH brute (65 octets), liée à l'enveloppe. */
  ecPublic: Uint8Array;
  /** Clé secrète ML-KEM (2400 octets), recalculable depuis la graine. */
  pqSecret: Uint8Array;
}

const concat = (...parts: Uint8Array[]): Bytes => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
};

/** Nouvelle graine ML-KEM (64 octets aléatoires). C'est la graine qu'on garde chiffrée : tout le reste s'en déduit. */
export const newPqSeed = (): Bytes => crypto.getRandomValues(new Uint8Array(PQ_SEED_BYTES));

/** Paire ML-KEM-768 déterministe depuis la graine : { publicKey: 1184 o, secretKey: 2400 o }. */
export function pqKeysFromSeed(seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array } {
  if (seed.length !== PQ_SEED_BYTES) throw new Error("Graine ML-KEM invalide");
  return ml_kem768.keygen(seed);
}

async function combine(ssPq: Uint8Array, ssEc: Uint8Array, transcript: Uint8Array): Promise<CryptoKey> {
  // HKDF limite « info » à 1024 octets (Node) : on y met l'empreinte de la transcription, qui la lie tout autant.
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", transcript as Bytes));
  const base = await crypto.subtle.importKey("raw", concat(ssPq, ssEc), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: concat(LABEL, digest) },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

const importEcPublic = (raw: Uint8Array) => crypto.subtle.importKey("raw", raw as Bytes, { name: "ECDH", namedCurve: "P-256" }, false, []);

/** Chiffre `plain` pour un destinataire qui a une clé ECDH (base64url, 65 o) ET une clé publique ML-KEM-768 (1184 o). */
export async function sealHybrid(recipientEcPublicB64: string, recipientPqPublic: Uint8Array, plain: Bytes): Promise<string> {
  const ecRaw = fromB64u(recipientEcPublicB64);
  if (ecRaw.length !== EC_PUBLIC_BYTES) throw new Error("Clé publique ECDH invalide");
  if (recipientPqPublic.length !== PQ_PUBLIC_BYTES) throw new Error("Clé publique ML-KEM invalide");

  const eph = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const ssEc = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: await importEcPublic(ecRaw) }, eph.privateKey, 256));
  const ephPub = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(recipientPqPublic);

  const key = await combine(sharedSecret, ssEc, concat(ephPub, cipherText, ecRaw, recipientPqPublic));
  const header = concat(new Uint8Array([SEAL_V2]), ephPub, cipherText);
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: header }, key, plain));
  return toB64u(concat(header, iv, ct));
}

/** Vrai si l'enveloppe est au format hybride (sinon : ancien format ECDH seul, voir member-crypto.ts). */
export function isHybridSealed(sealed: string): boolean {
  try {
    return fromB64u(sealed)[0] === SEAL_V2;
  } catch {
    return false;
  }
}

/** Ouvre une enveloppe produite par `sealHybrid`. Lève une erreur si une seule des deux clés est fausse ou si quoi que ce soit a été modifié. */
export async function openHybrid(sealed: string, keys: HybridKeys): Promise<Bytes> {
  const data = fromB64u(sealed);
  if (data.length < HEADER_BYTES + IV_BYTES + TAG_BYTES || data[0] !== SEAL_V2) throw new Error("Message chiffré invalide");
  const header = data.slice(0, HEADER_BYTES);
  const ephPub = header.slice(1, 1 + EC_PUBLIC_BYTES);
  const kemCt = header.slice(1 + EC_PUBLIC_BYTES);

  const ssEc = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: await importEcPublic(ephPub) }, keys.ecPrivate, 256));
  const ssPq = ml_kem768.decapsulate(kemCt, keys.pqSecret); // rejet implicite : un chiffré altéré donne un secret quelconque, jamais d'erreur exploitable
  const pqPublic = keys.pqSecret.slice(1152, 1152 + PQ_PUBLIC_BYTES); // la clé secrète ML-KEM embarque la clé publique (dk | ek | H(ek) | z)

  const key = await combine(ssPq, ssEc, concat(ephPub, kemCt, keys.ecPublic, pqPublic));
  const iv = data.slice(HEADER_BYTES, HEADER_BYTES + IV_BYTES);
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: header }, key, data.slice(HEADER_BYTES + IV_BYTES)));
}
