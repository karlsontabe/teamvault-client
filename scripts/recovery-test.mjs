// Tests de la clé de récupération (src/lib/member-crypto.ts). Sans serveur ni base. Usage : npm run test:recovery
import {
  createMemberKeys, createRecovery, newRecoveryKey, openVaultKeys, parseRecoveryKey, sealVaultKeys, recoverMemberKeys, rewrapMemberKeys, unlockMemberKeys, upgradeMemberKeys,
} from "../src/lib/member-crypto.ts";

let failed = 0;
const check = (name, ok, extra = "") => {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${ok ? "" : extra ? "  -> " + extra : ""}`);
  if (!ok) failed++;
};
const rejects = async (fn) => { try { await fn(); return false; } catch { return true; } };

// --- Format de la clé
const k1 = newRecoveryKey();
check("clé : 8 groupes de 4 caractères", /^([0-9A-HJKMNP-TV-Z]{4}-){7}[0-9A-HJKMNP-TV-Z]{4}$/.test(k1), k1);
check("clé : deux clés neuves diffèrent", newRecoveryKey() !== k1);
const raw = parseRecoveryKey(k1);
check("clé : se relit en 20 octets", raw?.length === 20);
check("clé : minuscules, espaces et sans tirets acceptés", parseRecoveryKey(k1.toLowerCase().replace(/-/g, " "))?.every((v, i) => v === raw[i]) === true);
check("clé : trop courte refusée", parseRecoveryKey(k1.slice(0, -1)) === null);
check("clé : trop longue refusée", parseRecoveryKey(k1 + "A") === null);
check("clé : caractère invalide refusé", parseRecoveryKey(k1.slice(0, -1) + "U") === null);
check("clé : vide refusée", parseRecoveryKey("") === null);
// O lu comme 0, I et L comme 1 : deux écritures du même texte donnent les mêmes octets.
check("clé : O = 0 et I = L = 1", (() => {
  const a = parseRecoveryKey("OOOO-IIII-LLLL-0000-1111-0000-1111-0000");
  const b = parseRecoveryKey("0000-1111-1111-0000-1111-0000-1111-0000");
  return a && b && a.every((v, i) => v === b[i]);
})());

// --- Création du compte : la phrase ouvre, la clé de récupération aussi
const phrase = "phrase-de-test-Zz9-longue!";
const acct = await createMemberKeys(phrase);
check("compte : une clé de récupération est produite", typeof acct.recoveryKey === "string" && !!acct.stored.recovery_enc);
check("compte : la phrase ouvre les clés", !!(await unlockMemberKeys(acct.stored, phrase)).privateKey);
check("compte : une mauvaise phrase est refusée", await rejects(() => unlockMemberKeys(acct.stored, "mauvaise-phrase-Zz9!")));
check("compte : le bloc de récupération ne contient pas la clé", !acct.stored.recovery_enc.includes(acct.recoveryKey.replace(/-/g, "")));

// --- Récupération : nouvelle phrase, mêmes clés
const newPhrase = "nouvelle-phrase-Zz9-solide!";
const rec = await recoverMemberKeys(acct.stored, acct.recoveryKey, newPhrase);
check("récupération : la nouvelle phrase ouvre les clés", !!(await unlockMemberKeys(rec.stored, newPhrase)).privateKey);
check("récupération : l'ancienne phrase ne les ouvre plus", await rejects(() => unlockMemberKeys(rec.stored, phrase)));
check("récupération : mêmes clés publiques (les accès restent valables)", rec.stored.public_key === acct.stored.public_key && rec.stored.pq_public_key === acct.stored.pq_public_key);
check("récupération : même contenu de clé privée", rec.pkcs8B64 === acct.pkcs8B64 && rec.pq?.seedB64 === acct.pq?.seedB64);
check("récupération : la clé de récupération reste valable ensuite", !!(await recoverMemberKeys(rec.stored, acct.recoveryKey, "troisieme-phrase-Zz9-ok!")).privateKey);
check("récupération : le bloc de récupération est conservé", rec.stored.recovery_enc === acct.stored.recovery_enc);
check("récupération : écriture en minuscules sans tirets acceptée", !!(await recoverMemberKeys(acct.stored, acct.recoveryKey.toLowerCase().replace(/-/g, ""), newPhrase)).privateKey);

// --- Refus
const other = newRecoveryKey();
check("refus : une autre clé de récupération", await rejects(() => recoverMemberKeys(acct.stored, other, newPhrase)));
check("refus : une clé mal formée", await rejects(() => recoverMemberKeys(acct.stored, "pas une clé", newPhrase)));
check("refus : compte sans clé de récupération", await rejects(() => recoverMemberKeys({ ...acct.stored, recovery_enc: null }, acct.recoveryKey, newPhrase)));
const flipped = acct.stored.recovery_enc.slice(0, -2) + (acct.stored.recovery_enc.endsWith("AA") ? "BB" : "AA");
check("refus : bloc de récupération altéré", await rejects(() => recoverMemberKeys({ ...acct.stored, recovery_enc: flipped }, acct.recoveryKey, newPhrase)));

// --- Compte existant : création de la clé, puis changement de phrase
const c = await createRecovery(acct.stored, phrase);
check("existant : nouvelle clé créée avec la phrase", !!c.recoveryKey && !!c.recovery_enc && c.recoveryKey !== acct.recoveryKey);
check("existant : la nouvelle clé récupère le compte", !!(await recoverMemberKeys({ ...acct.stored, recovery_enc: c.recovery_enc }, c.recoveryKey, newPhrase)).privateKey);
check("existant : l'ancienne clé ne marche plus avec le nouveau bloc", await rejects(() => recoverMemberKeys({ ...acct.stored, recovery_enc: c.recovery_enc }, acct.recoveryKey, newPhrase)));
check("existant : mauvaise phrase refusée", await rejects(() => createRecovery(acct.stored, "mauvaise-phrase-Zz9!")));

// Changer de phrase ne touche pas au contenu chiffré par la clé de récupération : le bloc reste valable.
const rewrapped = await rewrapMemberKeys({ ...acct.stored }, phrase, "autre-phrase-Zz9-encore!");
check("changement de phrase : le bloc de récupération suit le compte, inchangé", rewrapped.recovery_enc === acct.stored.recovery_enc);
check("changement de phrase : la clé de récupération marche toujours", !!(await recoverMemberKeys(rewrapped, acct.recoveryKey, newPhrase)).privateKey);
check("changement de phrase : l'ancienne phrase ne marche plus", await rejects(() => unlockMemberKeys(rewrapped, phrase)));

// --- Migration d'un ancien compte : le contenu chiffré change, donc l'ancienne copie de récupération est effacée
const legacyPlain = await createMemberKeys(phrase);
const noPq = { ...legacyPlain.stored, pq_public_key: null };
// (un compte d'avant n'a pas de graine ML-KEM : on ne peut pas le fabriquer ici sans l'API interne ; on vérifie seulement le refus propre)
check("migration : un compte déjà post-quantique refuse la mise à niveau", await rejects(() => upgradeMemberKeys(legacyPlain.stored, phrase)));
void noPq;

// --- Sauvegarde des clés de coffres
const VID1 = "6f1c2a3e-1111-4222-8333-444455556666", VID2 = "7a2d3b4f-aaaa-4bbb-8ccc-ddddeeeeffff";
const VK1 = "A".repeat(43), VK2 = "b-_".repeat(14) + "Z";
const bk = await createMemberKeys(phrase);
const blob = await sealVaultKeys(bk.pkcs8B64, { [VID1]: VK1, [VID2]: VK2 });
const back = await openVaultKeys(bk.pkcs8B64, blob);
check("sauvegarde : relue à l'identique", back[VID1] === VK1 && back[VID2] === VK2 && Object.keys(back).length === 2);
check("sauvegarde : deux chiffrements du même contenu diffèrent", (await sealVaultKeys(bk.pkcs8B64, { [VID1]: VK1 })) !== (await sealVaultKeys(bk.pkcs8B64, { [VID1]: VK1 })));
check("sauvegarde : refusée avec les clés d'un autre compte", await rejects(async () => openVaultKeys((await createMemberKeys(phrase)).pkcs8B64, blob)));
check("sauvegarde : un bloc altéré est refusé", await rejects(() => openVaultKeys(bk.pkcs8B64, blob.slice(0, -4) + (blob.endsWith("AAAA") ? "BBBB" : "AAAA"))));
check("sauvegarde : un bloc tronqué est refusé", await rejects(() => openVaultKeys(bk.pkcs8B64, blob.slice(0, 10))));
const junk = await openVaultKeys(bk.pkcs8B64, await sealVaultKeys(bk.pkcs8B64, { "pas-un-uuid": VK1, [VID1]: "trop-court", [VID2]: VK2 }));
check("sauvegarde : les entrées mal formées sont écartées", Object.keys(junk).length === 1 && junk[VID2] === VK2);
// Elle reste lisible après un changement de phrase ET après une récupération avec la clé de récupération (même clé privée).
const bkNew = await rewrapMemberKeys(bk.stored, phrase, "une autre phrase tout aussi longue 456");
const afterRewrap = await unlockMemberKeys(bkNew, "une autre phrase tout aussi longue 456");
check("sauvegarde : lisible après un changement de phrase", (await openVaultKeys(afterRewrap.pkcs8B64, blob))[VID1] === VK1);
const afterRecovery = await recoverMemberKeys(bk.stored, bk.recoveryKey, "encore une autre phrase 789 bien longue");
check("sauvegarde : lisible après une récupération avec la clé", (await openVaultKeys(afterRecovery.pkcs8B64, blob))[VID2] === VK2);

console.log(failed ? `\n${failed} test(s) en échec` : "\nTous les tests passent");
process.exit(failed ? 1 : 0);
