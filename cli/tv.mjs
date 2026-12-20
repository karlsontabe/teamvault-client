#!/usr/bin/env node
// Team Vault en ligne de commande : utilise vos coffres comme variables d'environnement.
// Aucune dépendance (Node 18+). Le déchiffrement se fait ici, sur votre machine : le serveur ne voit jamais les clés.
//
// Avec votre compte (recommandé) :
//   tv login                                      connecte cette machine (code à approuver dans le navigateur)
//   tv vaults                                     liste les coffres auxquels cette machine a accès
//   tv pull <coffre> [--out .env] [--all] [--force]
//   tv run  <coffre> [--all] -- <commande> [args…]
//   tv set  <coffre> NOM[=valeur]… [--env fichier] [--account] [--force]   ajoute ou remplace des secrets (droit d'écriture requis)
//   tv rm   <coffre> NOM… [--yes]                supprime des secrets (droit d'écriture requis)
//   tv whoami | tv logout
//
// Avec un lien de partage (sans compte) : mettez le lien entre guillemets à la place du nom du coffre.

import { spawn } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, hostname, userInfo } from "node:os";
import { join } from "node:path";

const VERSION = "0.4.1";
/** Adresse du service par défaut : modifiable avec --server ou la variable TV_SERVER. */
const DEFAULT_SERVER = "https://www.teamvault.fr";
const HELP = `Team Vault CLI ${VERSION}

Avec votre compte :
  tv login [--server URL] [--name NOM]   connecte cette machine (à approuver dans le navigateur)
  tv vaults                              liste les coffres accessibles à cette machine
  tv pull <coffre> [--out .env] [--all] [--force]
  tv run  <coffre> [--all] -- <commande> [args…]
  tv set  <coffre> NOM[=valeur]… [--force]   ajoute un secret ; sans « =valeur », la valeur est demandée (saisie masquée)
  tv set  <coffre> --env <fichier> [--force] importe un fichier .env
  tv set  <coffre> NOM --account [--username ID] [--url URL]   ajoute un compte (identifiant et mot de passe)
  tv rm   <coffre> NOM… [--yes]          supprime des secrets
  tv whoami                              état de la connexion
  tv logout                              déconnecte et révoque cette machine

Avec un lien de partage (sans compte), remplacez <coffre> par le lien entre guillemets :
  tv pull "<lien>" [--passphrase "…"]    (ou la variable TV_PASSPHRASE si le lien est protégé)

Options :
  --out <fichier>  fichier à écrire (défaut : .env)
  --all            inclut aussi les comptes (identifiant/mot de passe), pas seulement les secrets
  --force          remplace le fichier (pull) ou le secret (set) s'il existe déjà
  --env <fichier>  fichier .env à importer (set)
  --account        enregistre un compte au lieu d'un secret (set)
  --username <id>  identifiant du compte ; --url <adresse> : site du compte
  --yes            ne demande pas de confirmation (rm)
  --server <url>   adresse du service (défaut : ${DEFAULT_SERVER}, ou variable TV_SERVER)
`;

const fail = (msg) => {
  console.error(`tv : ${msg}`);
  process.exit(1);
};

// ---------- Encodage et chiffrement (AES-256-GCM, ECDH P-256 : même format que le navigateur) ----------
const b64u = (s) => Uint8Array.from(Buffer.from(s.replace(/-/g, "+").replace(/_/g, "/"), "base64"));
const toB64u = (bytes) => Buffer.from(bytes).toString("base64url");
const sha256Hex = async (s) => Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s))).toString("hex");
const ECDH = { name: "ECDH", namedCurve: "P-256" };

// Valeur d'un secret liée à son libellé (données associées AES-GCM « tv2|<libellé> ») : mêmes règles que le site (src/lib/crypto.ts).
// Lecture : essai avec liaison, puis ancien format. Écriture : liée seulement quand BIND_SECRET_VALUES passe à true (après mise à jour de tous les outils).
const BIND_SECRET_VALUES = false;
const bindAad = (label) => new TextEncoder().encode(`tv2|${label}`);

async function decryptValue(key, payload, label) {
  const d = b64u(payload);
  const iv = d.slice(0, 12);
  try {
    return new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: bindAad(label) }, key, d.slice(12)));
  } catch {
    return new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, d.slice(12)));
  }
}

async function encryptValue(key, plain, label) {
  if (!BIND_SECRET_VALUES) return encrypt(key, plain);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: bindAad(label) }, key, new TextEncoder().encode(plain)));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv);
  out.set(ct, iv.length);
  return toB64u(out);
}

async function decrypt(key, payload) {
  const d = b64u(payload);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: d.slice(0, 12) }, key, d.slice(12));
  return new TextDecoder().decode(plain);
}

export async function encrypt(key, plain) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(plain)));
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv);
  out.set(ct, iv.length);
  return toB64u(out);
}

/** Paire de clés de la machine : la clé privée ne quitte jamais ce poste (elle est enregistrée dans le fichier d'identifiants). */
export async function generateDeviceKeys() {
  const pair = await crypto.subtle.generateKey(ECDH, true, ["deriveBits"]);
  return {
    publicKey: toB64u(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey))),
    privateKey: toB64u(new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey))),
  };
}

/** Empreinte lisible d'une clé publique (identique à celle de la page d'approbation) : « AB12 CD34 … ». */
export async function fingerprint(publicKey) {
  return (await sha256Hex(publicKey)).slice(0, 20).toUpperCase().replace(/(.{4})(?=.)/g, "$1 ");
}

/** Ouvre un message chiffré pour la clé publique de cette machine (clé éphémère + IV + texte chiffré, via ECDH et HKDF). */
export async function unseal(sealed, privateKeyB64) {
  const data = b64u(sealed);
  if (data.length < 65 + 12 + 16) throw new Error("clé chiffrée invalide");
  const priv = await crypto.subtle.importKey("pkcs8", b64u(privateKeyB64), ECDH, false, ["deriveBits"]);
  const eph = await crypto.subtle.importKey("raw", data.slice(0, 65), ECDH, false, []);
  const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: eph }, priv, 256);
  const base = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const k = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(32), info: new TextEncoder().encode("team-vault/wrap/v1") },
    base, { name: "AES-GCM", length: 256 }, false, ["decrypt"],
  );
  return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: data.slice(65, 77) }, k, data.slice(77)));
}

const importAes = (raw) => crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["decrypt", "encrypt"]);

// ---------- Contenu d'un coffre ----------
/** Contenu d'un élément : JSON v2 { k: genre, p: valeur, u: identifiant, … } ou ancien texte simple. */
export function decodeItem(label, payload) {
  if (payload.startsWith('{"v":2')) {
    try {
      const o = JSON.parse(payload);
      return { label, kind: o.k === "account" ? "account" : "secret", value: String(o.p ?? ""), username: String(o.u ?? "") };
    } catch {}
  }
  return { label, kind: "secret", value: payload, username: "" };
}

/** Valeur prête pour un fichier .env : entre guillemets dès qu'un caractère risque d'être mal lu. */
export function quoteEnv(v) {
  if (v === "") return "";
  if (/^[A-Za-z0-9_@%+=:,./-]+$/.test(v)) return v;
  return `"${v.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n").replace(/\r/g, "\\r")}"`;
}

const VALID_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** Transforme les éléments du coffre en paires NOM=valeur ; renvoie aussi ce qui a été ignoré, et pourquoi. */
export function toEnvPairs(items, includeAccounts) {
  const pairs = [];
  const skipped = [];
  const seen = new Set();
  for (const it of items) {
    if (it.kind === "account" && !includeAccounts) {
      skipped.push(`${it.label} (compte : utilisez --all)`);
      continue;
    }
    if (!VALID_NAME.test(it.label)) {
      skipped.push(`${it.label} (nom invalide pour une variable d'environnement)`);
      continue;
    }
    if (seen.has(it.label)) {
      skipped.push(`${it.label} (doublon : la première valeur est gardée)`);
      continue;
    }
    seen.add(it.label);
    pairs.push([it.label, it.value]);
  }
  return { pairs, skipped };
}

const decryptRows = async (key, rows) =>
  Promise.all(rows.map(async (r) => {
    const label = await decrypt(key, r.label_enc);
    return decodeItem(label, await decryptValue(key, r.value_enc, label));
  }));

// ---------- Avec un lien de partage ----------
export async function fetchItems(link, passphrase = process.env.TV_PASSPHRASE) {
  let url;
  try {
    url = new URL(link);
  } catch {
    fail("lien invalide : copiez l'adresse complète, entre guillemets.");
  }
  const token = /^\/s\/([A-Za-z0-9_-]{43})$/.exec(url.pathname)?.[1];
  let keyB64 = /(?:^#|&)k=([A-Za-z0-9_-]+)/.exec(url.hash)?.[1];
  const sealed = /(?:^#|&)p=((?:v2\.)?[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)/.exec(url.hash)?.[1];
  if (!token) fail("ce n'est pas un lien de partage (il doit contenir /s/…).");
  if (!keyB64 && !sealed) fail("la clé de déchiffrement manque (la partie après « # »). Copiez le lien complet, entre guillemets.");
  if (!keyB64) {
    // Lien protégé par une phrase de passe : la clé du coffre est chiffrée par une clé dérivée de la phrase (PBKDF2).
    // « v2.<sel>.<clé> » : 600 000 itérations ; les anciens liens « <sel>.<clé> » : 300 000.
    if (!passphrase) fail('ce lien est protégé par une phrase de passe : ajoutez --passphrase "…" (ou la variable TV_PASSPHRASE).');
    try {
      const parts = sealed.split(".");
      const v2 = parts[0] === "v2";
      const [s, b] = v2 ? [parts[1], parts[2]] : parts;
      const blob = b64u(b);
      const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(passphrase.normalize("NFKC")), "PBKDF2", false, ["deriveKey"]);
      const pk = await crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: b64u(s), iterations: v2 ? 600_000 : 300_000 }, base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
      keyB64 = toB64u(new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: blob.slice(0, 12) }, pk, blob.slice(12))));
    } catch {
      fail("phrase de passe incorrecte.");
    }
  }
  const raw = b64u(keyB64);
  if (raw.length !== 32) fail("clé invalide dans le lien.");
  const key = await importAes(raw);

  const res = await fetch(`${url.origin}/api/share/${token}`, { cache: "no-store" }).catch((e) => fail(`serveur injoignable (${e.message}).`));
  const json = await res.json().catch(() => ({}));
  if (!res.ok) fail(json.error ?? `réponse inattendue du serveur (${res.status}).`);
  if (json.oneTime) console.error("tv : attention, ce lien était à usage unique : il vient d'être détruit. Gardez le résultat.");
  try {
    return await decryptRows(key, json.secrets);
  } catch {
    fail("déchiffrement impossible : la clé du lien ne correspond pas au coffre.");
  }
}

// ---------- Avec votre compte : identifiants de cette machine ----------
export function configDir() {
  if (process.env.TV_CONFIG_DIR) return process.env.TV_CONFIG_DIR;
  if (process.platform === "win32") return join(process.env.APPDATA || join(homedir(), "AppData", "Roaming"), "team-vault");
  return join(process.env.XDG_CONFIG_HOME || join(homedir(), ".config"), "team-vault");
}
const credFile = () => join(configDir(), "credentials.json");

export function loadCredentials() {
  try {
    return JSON.parse(readFileSync(credFile(), "utf8"));
  } catch {
    return null;
  }
}

function saveCredentials(c) {
  mkdirSync(configDir(), { recursive: true, mode: 0o700 });
  writeFileSync(credFile(), JSON.stringify(c, null, 2), { mode: 0o600 });
  try {
    chmodSync(credFile(), 0o600);
  } catch {}
}

const normServer = (s) => s.replace(/\/+$/, "");

async function api(server, path, { method = "GET", token, body } = {}) {
  const res = await fetch(`${server}${path}`, {
    method,
    headers: { ...(body ? { "content-type": "application/json" } : {}), ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
    cache: "no-store",
  }).catch((e) => fail(`serveur injoignable (${e.message}).`));
  const json = await res.json().catch(() => ({}));
  return { status: res.status, ok: res.ok, json };
}

async function login(flags) {
  const server = normServer(flags.server || process.env.TV_SERVER || loadCredentials()?.server || DEFAULT_SERVER);
  const name = (flags.name || `${userInfo().username}@${hostname()}`).slice(0, 80);
  const keys = await generateDeviceKeys();
  const token = toB64u(crypto.getRandomValues(new Uint8Array(32)));
  const deviceCode = toB64u(crypto.getRandomValues(new Uint8Array(32)));
  const codeHash = await sha256Hex(deviceCode);
  const start = await api(server, "/api/cli/login/start", {
    method: "POST",
    body: { device_name: name, public_key: keys.publicKey, token_hash: await sha256Hex(token), code_hash: codeHash },
  });
  if (!start.ok) fail(start.json.error ?? `connexion impossible (${start.status}).`);
  const code = start.json.user_code;
  console.error(`\nPour connecter cette machine (« ${name} »), ouvrez dans votre navigateur :\n\n  ${server}/cli/${code}\n`);
  console.error(`Vérifiez que le code est ${code} et que l'empreinte affichée est :\n\n  ${await fingerprint(keys.publicKey)}\n`);
  console.error("En attente de votre approbation (10 minutes)…");
  const deadline = Date.now() + (start.json.expires_in ?? 600) * 1000;
  const wait = (start.json.interval ?? 3) * 1000;
  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, wait));
    const p = await api(server, "/api/cli/login/poll", { method: "POST", body: { code_hash: codeHash } });
    if (!p.ok) fail(p.json.error ?? `réponse inattendue (${p.status}).`);
    if (p.json.status === "approved") {
      saveCredentials({ server, token, deviceName: name, publicKey: keys.publicKey, privateKey: keys.privateKey, savedAt: new Date().toISOString() });
      console.error(`\ntv : machine connectée. Identifiants enregistrés dans ${credFile()} (lecture réservée à votre compte).`);
      console.error("tv : donnez-lui accès à vos coffres dans le navigateur (page d'approbation ou « Sécurité du compte »), puis : tv vaults");
      return;
    }
    if (p.json.status === "denied") fail("connexion refusée dans le navigateur.");
    if (p.json.status === "expired") fail("le code a expiré : relancez « tv login ».");
  }
  fail("le code a expiré : relancez « tv login ».");
}

function needCredentials() {
  const c = loadCredentials();
  if (!c?.token || !c.privateKey) fail("cette machine n'est pas connectée : lancez « tv login ».");
  return c;
}

/** Coffres accessibles à cette machine, avec leur nom déchiffré et leur clé. */
async function accountVaults(c) {
  const r = await api(c.server, "/api/cli/me", { token: c.token });
  if (r.status === 401) fail("connexion de cette machine expirée ou révoquée : relancez « tv login ».");
  if (!r.ok) fail(r.json.error ?? `réponse inattendue (${r.status}).`);
  return Promise.all(
    r.json.vaults.map(async (v) => {
      try {
        const key = await importAes(await unseal(v.wrapped_key, c.privateKey));
        return { id: v.id, name: await decrypt(key, v.name_enc), key, wrapped: v.wrapped_key, canWrite: v.can_write === true };
      } catch {
        return { id: v.id, name: "(illisible : la clé a changé, redonnez l'accès à cette machine)", key: null, wrapped: v.wrapped_key, canWrite: false };
      }
    }),
  );
}

/** Retrouve un coffre de cette machine par son nom (partiel) ou son identifiant. */
async function resolveVault(target) {
  const c = needCredentials();
  const vaults = await accountVaults(c);
  if (vaults.length === 0) fail("cette machine n'a accès à aucun coffre : donnez-lui accès dans le navigateur (« Sécurité du compte »).");
  const t = target.toLowerCase();
  const exact = vaults.filter((v) => v.name.toLowerCase() === t || v.id === target);
  const found = exact.length ? exact : vaults.filter((v) => v.id.startsWith(target) || v.name.toLowerCase().includes(t));
  if (found.length === 0) fail(`aucun coffre « ${target} ». Coffres disponibles : ${vaults.map((v) => v.name).join(", ")}.`);
  if (found.length > 1) fail(`« ${target} » correspond à plusieurs coffres : ${found.map((v) => `${v.name} (${v.id.slice(0, 8)})`).join(", ")}. Précisez le nom ou l'identifiant.`);
  const v = found[0];
  if (!v.key) fail(`le coffre « ${v.name} » n'est plus lisible par cette machine : la clé a changé, redonnez-lui l'accès dans le navigateur.`);
  return { c, v };
}

async function fetchRows(c, v) {
  const r = await api(c.server, `/api/cli/me/vaults/${v.id}/secrets`, { token: c.token });
  if (r.status === 401) fail("connexion de cette machine expirée ou révoquée : relancez « tv login ».");
  if (!r.ok) fail(r.json.error ?? `réponse inattendue (${r.status}).`);
  return r.json.secrets;
}

async function accountItems(target) {
  const { c, v } = await resolveVault(target);
  const rows = await fetchRows(c, v);
  try {
    return await decryptRows(v.key, rows);
  } catch {
    fail("déchiffrement impossible : la clé du coffre a changé, redonnez l'accès à cette machine dans le navigateur.");
  }
}

// ---------- Écriture : tv set / tv rm (droit d'écriture donné coffre par coffre, dans le navigateur) ----------
let stdinUsed = false;

/** Lit une valeur sans l'afficher (terminal) ou depuis l'entrée standard (« cat clé.pem | tv set … »). */
function readHidden(question) {
  return new Promise((resolve) => {
    const stdin = process.stdin;
    if (!stdin.isTTY) {
      if (stdinUsed) fail("une seule valeur peut être lue depuis l'entrée standard : passez les autres sous la forme NOM=valeur.");
      stdinUsed = true;
      let data = "";
      stdin.setEncoding("utf8");
      stdin.on("data", (chunk) => (data += chunk));
      stdin.on("end", () => resolve(data.replace(/\r?\n$/, "")));
      return;
    }
    process.stderr.write(question);
    let buf = "";
    const finish = () => {
      stdin.removeListener("data", onData);
      stdin.setRawMode(false);
      stdin.pause();
      process.stderr.write("\n");
    };
    const onData = (chunk) => {
      for (const ch of chunk) {
        if (ch === "\r" || ch === "\n") {
          finish();
          return resolve(buf);
        }
        if (ch === "\u0003") {
          finish();
          process.exit(130);
        }
        if (ch === "\u007f" || ch === "\b") buf = buf.slice(0, -1);
        else if (ch >= " ") buf += ch;
      }
    };
    stdin.setEncoding("utf8");
    stdin.setRawMode(true);
    stdin.resume();
    stdin.on("data", onData);
  });
}

async function confirm(question) {
  if (!process.stdin.isTTY) fail("confirmation impossible hors terminal : ajoutez --yes.");
  process.stderr.write(`${question} (o/N) `);
  const answer = await new Promise((resolve) => {
    process.stdin.setEncoding("utf8");
    process.stdin.once("data", (d) => {
      process.stdin.pause();
      resolve(String(d).trim().toLowerCase());
    });
    process.stdin.resume();
  });
  return answer === "o" || answer === "oui" || answer === "y" || answer === "yes";
}

/** Lignes NOM=valeur d'un fichier .env (commentaires et « export » ignorés), comme l'import du navigateur. */
export function parseEnvFile(text) {
  const out = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const m = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$/.exec(line);
    if (!m) continue;
    let v = m[2].trim();
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
    out.push([m[1], v]);
  }
  return out;
}

const ENV_CATEGORY = "Variables d’environnement";

/** Contenu chiffré d'un élément (même format que le navigateur). Un élément existant garde ses notes, catégorie et étiquettes. */
export function buildPayload(existing, { kind, value, username, url }) {
  let o = {};
  if (existing?.startsWith('{"v":2')) {
    try {
      o = JSON.parse(existing);
    } catch {}
  }
  const next = { v: 2, k: kind, p: value, u: username ?? o.u ?? "", w: url ?? o.w ?? "", n: o.n ?? "", c: o.c ?? (kind === "secret" ? ENV_CATEGORY : "") };
  if (o.t?.length) next.t = o.t;
  return JSON.stringify(next);
}

function writeError(r) {
  if (r.status === 401) fail("connexion de cette machine expirée ou révoquée : relancez « tv login ».");
  if (r.status === 403) fail("cette machine n'a pas le droit d'écrire dans ce coffre : donnez-lui l'écriture dans le navigateur (« Sécurité du compte », case « Peut aussi écrire »).");
  if (r.status === 409) fail(r.json.error ?? "conflit : relancez la commande.");
  fail(r.json.error ?? `réponse inattendue (${r.status}).`);
}

async function loadWritable(target) {
  const { c, v } = await resolveVault(target);
  if (!v.canWrite) fail(`cette machine n'a que la lecture sur « ${v.name} » : donnez-lui l'écriture dans le navigateur (« Sécurité du compte », case « Peut aussi écrire »).`);
  const rows = await fetchRows(c, v);
  let existing;
  try {
    existing = await Promise.all(rows.map(async (r) => {
      const label = await decrypt(v.key, r.label_enc);
      return { id: r.id, label, payload: await decryptValue(v.key, r.value_enc, label) };
    }));
  } catch {
    fail("déchiffrement impossible : la clé du coffre a changé, redonnez l'accès à cette machine dans le navigateur.");
  }
  return { c, v, existing };
}

async function setSecrets(target, rest, flags) {
  const specs = [];
  for (const a of rest) {
    const i = a.indexOf("=");
    specs.push(i < 0 ? { label: a, value: undefined } : { label: a.slice(0, i), value: a.slice(i + 1) });
  }
  if (flags.env) {
    if (flags.account) fail("--env et --account ne se combinent pas.");
    let text;
    try {
      text = readFileSync(flags.env, "utf8");
    } catch (e) {
      fail(`impossible de lire ${flags.env} (${e.code ?? e.message}).`);
    }
    const pairs = parseEnvFile(text);
    if (pairs.length === 0) fail(`aucune variable trouvée dans ${flags.env}.`);
    for (const [label, value] of pairs) specs.push({ label, value });
  }
  if (specs.length === 0) fail("il manque le nom : tv set <coffre> NOM[=valeur]   (ou --env fichier)");
  if (flags.account && specs.length !== 1) fail("--account : un seul compte à la fois.");
  for (const sp of specs) {
    if (!sp.label || sp.label.length > 120 || /[\u0000-\u001f]/.test(sp.label)) fail(`nom invalide : « ${sp.label} » (1 à 120 caractères, sans retour à la ligne).`);
  }
  const names = specs.map((x) => x.label);
  const dup = names.find((n, i) => names.indexOf(n) !== i);
  if (dup) fail(`« ${dup} » apparaît plusieurs fois.`);

  const { c, v, existing } = await loadWritable(target);
  for (const sp of specs) {
    const same = existing.filter((e) => e.label === sp.label);
    if (same.length > 1) fail(`plusieurs éléments portent déjà le nom « ${sp.label} » : modifiez-les dans le navigateur.`);
    if (same.length === 1 && !flags.force) fail(`« ${sp.label} » existe déjà : ajoutez --force pour le remplacer.`);
  }
  if (!flags.env && specs.some((x) => x.value !== undefined) && process.stdin.isTTY) {
    console.error("tv : astuce : une valeur tapée dans la commande reste dans l'historique du terminal. Sans « =valeur », elle est demandée en saisie masquée.");
  }
  for (const sp of specs) {
    let value = sp.value;
    if (value === undefined) value = await readHidden(`${flags.account ? "Mot de passe" : "Valeur"} de ${sp.label} : `);
    if (value === "") fail(`valeur vide pour « ${sp.label} » : rien n'a été enregistré pour cet élément.`);
    const old = existing.find((e) => e.label === sp.label);
    const payload = buildPayload(old?.payload, { kind: flags.account ? "account" : "secret", value, username: flags.username, url: flags.url });
    if (payload.length > 28000) fail(`« ${sp.label} » est trop long (30 000 caractères au plus).`);
    const body = { wrapped_key: v.wrapped, label_enc: await encrypt(v.key, sp.label), value_enc: await encryptValue(v.key, payload, sp.label) };
    const r = old
      ? await api(c.server, `/api/cli/me/vaults/${v.id}/secrets`, { method: "PATCH", token: c.token, body: { ...body, id: old.id } })
      : await api(c.server, `/api/cli/me/vaults/${v.id}/secrets`, { method: "POST", token: c.token, body });
    if (!r.ok) writeError(r);
    console.error(`tv : ${sp.label} ${old ? "remplacé" : "ajouté"} dans « ${v.name} ».`);
  }
}

async function removeSecrets(target, names, flags) {
  if (names.length === 0) fail("il manque le nom : tv rm <coffre> NOM…");
  const { c, v, existing } = await loadWritable(target);
  const todo = names.map((n) => {
    const hit = existing.filter((e) => e.label === n);
    if (hit.length === 0) fail(`aucun élément « ${n} » dans « ${v.name} ».`);
    if (hit.length > 1) fail(`plusieurs éléments portent le nom « ${n} » : supprimez-les dans le navigateur.`);
    return hit[0];
  });
  if (!flags.yes && !(await confirm(`Supprimer ${todo.map((t) => t.label).join(", ")} de « ${v.name} » ?`))) fail("annulé : rien n'a été supprimé.");
  for (const t of todo) {
    const r = await api(c.server, `/api/cli/me/vaults/${v.id}/secrets`, { method: "DELETE", token: c.token, body: { wrapped_key: v.wrapped, id: t.id } });
    if (!r.ok) writeError(r);
    console.error(`tv : ${t.label} supprimé de « ${v.name} ».`);
  }
}

const isLink = (s) => /^https?:\/\//i.test(s);

function parseArgs(argv) {
  const flags = { out: ".env", all: false, force: false, passphrase: undefined, server: undefined, name: undefined, env: undefined, account: false, username: undefined, url: undefined, yes: false };
  const rest = [];
  let command = null;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--") {
      command = argv.slice(i + 1);
      break;
    }
    if (a === "--out") flags.out = argv[++i] ?? fail("--out demande un nom de fichier.");
    else if (a === "--all") flags.all = true;
    else if (a === "--force") flags.force = true;
    else if (a === "--passphrase") flags.passphrase = argv[++i] ?? fail("--passphrase demande une valeur.");
    else if (a === "--server") flags.server = argv[++i] ?? fail("--server demande une adresse.");
    else if (a === "--name") flags.name = argv[++i] ?? fail("--name demande un nom.");
    else if (a === "--env") flags.env = argv[++i] ?? fail("--env demande un nom de fichier.");
    else if (a === "--account") flags.account = true;
    else if (a === "--username") flags.username = argv[++i] ?? fail("--username demande une valeur.");
    else if (a === "--url") flags.url = argv[++i] ?? fail("--url demande une adresse.");
    else if (a === "--yes" || a === "-y") flags.yes = true;
    else rest.push(a);
  }
  return { flags, rest, command };
}

async function main() {
  const [sub, ...argv] = process.argv.slice(2);
  if (!sub || sub === "-h" || sub === "--help" || sub === "help") return console.log(HELP);
  if (sub === "-v" || sub === "--version") return console.log(VERSION);
  const { flags, rest, command } = parseArgs(argv);

  if (sub === "login") return login(flags);

  if (sub === "logout") {
    const c = loadCredentials();
    if (!c) return console.error("tv : cette machine n'était pas connectée.");
    await api(c.server, "/api/cli/me", { method: "DELETE", token: c.token }).catch(() => {});
    rmSync(credFile(), { force: true });
    return console.error("tv : machine déconnectée et révoquée.");
  }

  if (sub === "whoami") {
    const c = needCredentials();
    const vaults = await accountVaults(c);
    console.log(`${c.deviceName} · ${c.server}\n${vaults.length} coffre${vaults.length > 1 ? "s" : ""} accessible${vaults.length > 1 ? "s" : ""}`);
    return;
  }

  if (sub === "vaults") {
    const vaults = await accountVaults(needCredentials());
    if (vaults.length === 0) return console.error("tv : aucun coffre accessible : donnez accès à cette machine dans le navigateur (« Sécurité du compte »).");
    for (const v of vaults) console.log(`${v.name}\t${v.id.slice(0, 8)}`);
    return;
  }

  const target = rest[0];
  if (sub === "set" || sub === "rm") {
    if (!target) fail(`il manque le coffre : tv ${sub} <coffre> NOM…`);
    if (isLink(target)) fail("l'écriture se fait avec le compte de cette machine, pas avec un lien : lancez « tv login ».");
    return sub === "set" ? setSecrets(target, rest.slice(1), flags) : removeSecrets(target, rest.slice(1), flags);
  }
  if (sub === "pull" || sub === "run") {
    if (!target) fail(`il manque le coffre : tv ${sub} <coffre>${sub === "run" ? " -- <commande>" : ""}.`);
    if (sub === "run" && (!command || command.length === 0)) fail('il manque la commande : tv run <coffre> -- npm start');
    if (sub === "pull" && existsSync(flags.out) && !flags.force) fail(`${flags.out} existe déjà : ajoutez --force pour le remplacer.`);
    // La vérification du fichier se fait AVANT la lecture : un lien à usage unique ne doit pas être détruit pour rien.
    const items = isLink(target) ? await fetchItems(target, flags.passphrase ?? process.env.TV_PASSPHRASE) : await accountItems(target);
    const { pairs, skipped } = toEnvPairs(items, flags.all);
    for (const s of skipped) console.error(`tv : ignoré : ${s}`);

    if (sub === "pull") {
      writeFileSync(flags.out, pairs.map(([k, v]) => `${k}=${quoteEnv(v)}`).join("\n") + (pairs.length ? "\n" : ""), { mode: 0o600 });
      console.error(`tv : ${pairs.length} variable(s) écrite(s) dans ${flags.out}.`);
      if (!existsSync(".gitignore")) console.error("tv : pensez à ajouter ce fichier à .gitignore.");
      return;
    }

    const env = { ...process.env, ...Object.fromEntries(pairs) };
    // Lancement direct (sans shell) : les chemins avec espaces et les arguments restent intacts. Sous Windows, les
    // commandes comme « npm » sont des fichiers .cmd qui exigent un shell : on réessaie alors avec.
    const launch = (shell) => {
      const child = spawn(command[0], command.slice(1), { env, stdio: "inherit", shell });
      child.on("exit", (code, signal) => process.exit(code ?? (signal ? 1 : 0)));
      child.on("error", (e) => {
        if (!shell && process.platform === "win32" && (e.code === "ENOENT" || e.code === "EINVAL")) return launch(true);
        fail(`impossible de lancer « ${command[0]} » (${e.message}).`);
      });
    };
    launch(false);
    return;
  }

  fail(`commande inconnue « ${sub} ». Essayez : tv --help`);
}

// Ne s'exécute que lancé directement (pas quand les tests importent les fonctions).
if (import.meta.url === new URL(process.argv[1] ?? "", "file://").href || process.argv[1]?.endsWith("tv.mjs")) await main();
