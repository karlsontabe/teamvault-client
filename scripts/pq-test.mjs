// Tests de l'enveloppe hybride ML-KEM-768 + ECDH P-256 (src/lib/hybrid-seal.ts). Sans serveur ni base. Usage : npm run test:pq
import { generateVaultKey, exportKey, fromB64u, toB64u } from "../src/lib/crypto.ts";
import { createMemberKeys, openSealed, sealToPublic } from "../src/lib/member-crypto.ts";
import {
  EC_PUBLIC_BYTES, PQ_PUBLIC_BYTES, PQ_SEED_BYTES, isHybridSealed, newPqSeed, openHybrid, pqKeysFromSeed, sealHybrid,
} from "../src/lib/hybrid-seal.ts";

let failed = 0;
const check = (name, ok, extra = "") => {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${ok ? "" : extra ? "  -> " + extra : ""}`);
  if (!ok) failed++;
};
const rejects = async (fn) => { try { await fn(); return false; } catch { return true; } };
const te = new TextEncoder();
const same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

/** Un membre : ECDH P-256 exportable (comme createMemberKeys) + ML-KEM depuis une graine. */
async function member() {
  const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const ecPublic = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const seed = newPqSeed();
  const pq = pqKeysFromSeed(seed);
  return { ecPublicB64: toB64u(ecPublic), pqPublic: pq.publicKey, keys: { ecPrivate: pair.privateKey, ecPublic, pqSecret: pq.secretKey }, seed, pair };
}

const alice = await member();
const bob = await member();
const vaultKey = fromB64u(await exportKey(await generateVaultKey()));

// --- Tailles et déterminisme
check("clé publique ECDH : 65 octets", alice.keys.ecPublic.length === EC_PUBLIC_BYTES);
check("clé publique ML-KEM-768 : 1184 octets", alice.pqPublic.length === PQ_PUBLIC_BYTES && PQ_PUBLIC_BYTES === 1184);
check("graine ML-KEM : 64 octets", PQ_SEED_BYTES === 64);
{
  const s = newPqSeed();
  check("ML-KEM : la même graine redonne les mêmes clés", same(pqKeysFromSeed(s).publicKey, pqKeysFromSeed(s).publicKey) && same(pqKeysFromSeed(s).secretKey, pqKeysFromSeed(s).secretKey));
  check("ML-KEM : la clé publique est dans la clé secrète à l'offset attendu", same(pqKeysFromSeed(s).secretKey.slice(1152, 1152 + 1184), pqKeysFromSeed(s).publicKey));
}

// --- Aller-retour
const sealed = await sealHybrid(alice.ecPublicB64, alice.pqPublic, vaultKey);
check("aller-retour : la clé du coffre est retrouvée", same(await openHybrid(sealed, alice.keys), vaultKey));
check("format : détecté comme hybride", isHybridSealed(sealed));
console.log(`      taille de l'enveloppe : ${fromB64u(sealed).length} octets, ${sealed.length} caractères base64url`);
check("deux scellements du même texte diffèrent", (await sealHybrid(alice.ecPublicB64, alice.pqPublic, vaultKey)) !== sealed);

// --- Il faut les DEUX clés
check("autre membre (ECDH et ML-KEM faux) : refusé", await rejects(() => openHybrid(sealed, bob.keys)));
check("bonne clé ECDH, mauvaise clé ML-KEM : refusé (ML-KEM protège si l'ECDH tombe)",
  await rejects(() => openHybrid(sealed, { ...alice.keys, pqSecret: bob.keys.pqSecret })));
check("mauvaise clé ECDH, bonne clé ML-KEM : refusé (ECDH protège si ML-KEM a un défaut)",
  await rejects(() => openHybrid(sealed, { ...alice.keys, ecPrivate: bob.keys.ecPrivate, ecPublic: bob.keys.ecPublic })));

// --- Toute altération est détectée, section par section
const raw = fromB64u(sealed);
const flip = (i) => { const c = raw.slice(); c[i] ^= 1; return toB64u(c); };
const sections = { "octet de version": 0, "clé éphémère ECDH": 10, "chiffré ML-KEM": 65 + 1 + 500, "IV": 1 + 65 + 1088 + 3, "texte chiffré": raw.length - 20, "sceau GCM": raw.length - 1 };
for (const [name, i] of Object.entries(sections)) check(`altération (${name}) : refusée`, await rejects(() => openHybrid(flip(i), alice.keys)));
check("message tronqué : refusé", await rejects(() => openHybrid(toB64u(raw.slice(0, raw.length - 5)), alice.keys)));
check("message trop court : refusé", await rejects(() => openHybrid(toB64u(raw.slice(0, 30)), alice.keys)));

// --- Entrées invalides à l'envoi
check("clé publique ML-KEM de mauvaise taille : refusée", await rejects(() => sealHybrid(alice.ecPublicB64, alice.pqPublic.slice(0, 100), vaultKey)));
check("clé publique ECDH de mauvaise taille : refusée", await rejects(() => sealHybrid(toB64u(alice.keys.ecPublic.slice(0, 40)), alice.pqPublic, vaultKey)));

// --- L'ancien format reste intact et distinct
{
  const m = await createMemberKeys("une phrase de test assez longue 123");
  const old = await sealToPublic(m.stored.public_key, vaultKey);
  check("ancien format : octet de version 0x04, non confondu avec l'hybride", fromB64u(old)[0] === 0x04 && !isHybridSealed(old));
  check("ancien format : s'ouvre toujours", same(await openSealed(old, m.privateKey), vaultKey));
  check("hybride refusé par l'ancien ouvreur", await rejects(() => openSealed(sealed, m.privateKey)));
  check("ancien format refusé par l'ouvreur hybride", await rejects(() => openHybrid(old, alice.keys)));
}

// --- Une enveloppe destinée à Alice ne peut pas être rejouée pour Bob (transcription liée)
{
  const forBob = await sealHybrid(bob.ecPublicB64, bob.pqPublic, vaultKey);
  check("l'enveloppe de Bob s'ouvre pour Bob", same(await openHybrid(forBob, bob.keys), vaultKey));
  check("l'enveloppe de Bob ne s'ouvre pas pour Alice", await rejects(() => openHybrid(forBob, alice.keys)));
}

// --- Comptes membres (member-crypto) : création v2, déverrouillage, session, changement de phrase, migration d'un compte d'avant
{
  const { argon2idAsync } = await import("@noble/hashes/argon2.js");
  const { ARGON2_PARAMS, createMemberKeys: create, unlockMemberKeys: unlock, privateFromPkcs8, rewrapMemberKeys, upgradeMemberKeys, wrapVaultKey, unwrapVaultKey, fingerprint } =
    await import("../src/lib/member-crypto.ts");
  const P1 = "Premiere phrase de test tres longue 4821", P2 = "Seconde phrase de test tres longue 9917";
  const vk = toB64u(vaultKey);

  const v2 = await create(P1);
  check("compte v2 : clé publique ML-KEM de 1579 caractères", v2.stored.pq_public_key?.length === 1579);
  const hyb = await wrapVaultKey(vk, v2.stored.public_key, v2.stored.pq_public_key);
  check("compte v2 : l'emballage est hybride (octet 0x02)", fromB64u(hyb)[0] === 0x02);
  check("compte v2 : la clé du coffre est retrouvée (clés fraîchement créées)", (await unwrapVaultKey(hyb, v2.privateKey)) === vk);
  const u = await unlock(v2.stored, P1);
  check("compte v2 : déverrouillage avec la phrase, puis ouverture", u.pq !== null && (await unwrapVaultKey(hyb, u.privateKey)) === vk);
  check("compte v2 : mauvaise phrase refusée", await rejects(() => unlock(v2.stored, "autre phrase longue 1234 abcd")));
  check("session : retour depuis le cache (PKCS#8 + graine) ouvre l'enveloppe hybride", (await unwrapVaultKey(hyb, await privateFromPkcs8(u.pkcs8B64, u.pq))) === vk);
  {
    let msg = "";
    try { await unwrapVaultKey(hyb, await privateFromPkcs8(u.pkcs8B64, null)); } catch (e) { msg = String(e.message); }
    check("session : sans graine, l'erreur demande de déverrouiller de nouveau", msg.includes("déverrouillez"), msg);
  }
  const rewrapped = await rewrapMemberKeys(v2.stored, P1, P2);
  check("changement de phrase : mêmes clés publiques", rewrapped.public_key === v2.stored.public_key && rewrapped.pq_public_key === v2.stored.pq_public_key);
  check("changement de phrase : la nouvelle phrase ouvre toujours les enveloppes hybrides", (await unwrapVaultKey(hyb, (await unlock(rewrapped, P2)).privateKey)) === vk);
  check("changement de phrase : l'ancienne phrase est refusée", await rejects(() => unlock(rewrapped, P1)));

  // Compte d'avant : ECDH seul, contenu = PKCS#8, Argon2id comme les comptes récents
  const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const pubB64 = toB64u(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)));
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const aesKey = await crypto.subtle.importKey("raw", await argon2idAsync(te.encode(P1.normalize("NFKC")), salt, { ...ARGON2_PARAMS, dkLen: 32 }), "AES-GCM", false, ["encrypt"]);
  const blob = new Uint8Array(12 + pkcs8.length + 16);
  blob.set(iv); blob.set(new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, pkcs8)), 12);
  const legacy = { public_key: pubB64, enc_private: toB64u(blob), salt: toB64u(salt), iterations: 0, kdf: "argon2id", kdf_m: ARGON2_PARAMS.m, kdf_t: ARGON2_PARAMS.t, kdf_p: ARGON2_PARAMS.p };
  const lu = await unlock(legacy, P1);
  check("compte d'avant : déverrouillage sans part post-quantique", lu.pq === null);
  const v1 = await wrapVaultKey(vk, pubB64, null);
  check("compte d'avant : l'emballage reste ECDH seul (octet 0x04)", fromB64u(v1)[0] === 0x04 && (await unwrapVaultKey(v1, lu.privateKey)) === vk);
  const up = await upgradeMemberKeys(legacy, P1);
  check("migration : la clé ECDH ne change pas, une clé ML-KEM est ajoutée", up.stored.public_key === pubB64 && up.stored.pq_public_key?.length === 1579);
  const uu = await unlock(up.stored, P1);
  check("migration : l'ancienne enveloppe ECDH s'ouvre toujours", (await unwrapVaultKey(v1, uu.privateKey)) === vk);
  const hyb2 = await wrapVaultKey(vk, pubB64, up.stored.pq_public_key);
  check("migration : les nouvelles enveloppes sont hybrides et s'ouvrent", fromB64u(hyb2)[0] === 0x02 && (await unwrapVaultKey(hyb2, uu.privateKey)) === vk);
  check("migration : refusée si le compte est déjà en v2", await rejects(() => upgradeMemberKeys(up.stored, P1)));
  check("migration : mauvaise phrase refusée", await rejects(() => upgradeMemberKeys(legacy, "mauvaise phrase 123456 xyz")));

  // États incohérents : on refuse plutôt que de deviner
  check("incohérence : graine présente mais pas de clé ML-KEM sur le serveur", await rejects(() => unlock({ ...up.stored, pq_public_key: null }, P1)));
  check("incohérence : clé ML-KEM présente mais pas de graine dans le contenu chiffré", await rejects(() => unlock({ ...legacy, pq_public_key: up.stored.pq_public_key }, P1)));
  check("incohérence : clé ML-KEM du serveur différente de celle de la graine", await rejects(() => unlock({ ...up.stored, pq_public_key: v2.stored.pq_public_key }, P1)));
  check("emballage : clé ML-KEM de mauvaise taille refusée", await rejects(() => wrapVaultKey(vk, pubB64, "AAAA")));

  // Empreintes : celles des comptes d'avant ne bougent pas ; celles des comptes v2 couvrent les deux clés
  const { sha256Hex } = await import("../src/lib/crypto.ts");
  const expected = (await sha256Hex(pubB64)).slice(0, 20).toUpperCase().replace(/(.{4})(?=.)/g, "$1 ");
  check("empreinte : inchangée pour un compte sans ML-KEM", (await fingerprint(pubB64)) === expected && (await fingerprint(pubB64, null)) === expected);
  check("empreinte : différente dès qu'une clé ML-KEM est présente", (await fingerprint(pubB64, up.stored.pq_public_key)) !== expected);
  check("empreinte : change si la clé ML-KEM change", (await fingerprint(pubB64, up.stored.pq_public_key)) !== (await fingerprint(pubB64, v2.stored.pq_public_key)));
}

// --- Vitesse (informatif)
{
  const t0 = performance.now();
  for (let i = 0; i < 10; i++) await openHybrid(await sealHybrid(alice.ecPublicB64, alice.pqPublic, vaultKey), alice.keys);
  const ms = (performance.now() - t0) / 10;
  console.log(`      sceller + ouvrir : ${ms.toFixed(1)} ms en moyenne`);
  check("vitesse : moins de 100 ms par aller-retour", ms < 100, `${ms.toFixed(1)} ms`);
}

console.log(`\n${failed === 0 ? "Tout est bon" : failed + " échec(s)"}`);
process.exit(failed ? 1 : 0);
