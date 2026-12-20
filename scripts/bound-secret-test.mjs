// Tests de la liaison valeur ↔ libellé des secrets (src/lib/crypto.ts). Sans serveur ni base. Usage : npm run test:bound
import { decryptSecretValue, decryptText, encryptSecretValue, encryptText, generateVaultKey } from "../src/lib/crypto.ts";

let failed = 0;
const check = (name, ok) => {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}`);
  if (!ok) failed++;
};
const rejects = async (p) => p.then(() => false, () => true);

const key = await generateVaultKey();
const other = await generateVaultKey();

const bound = await encryptSecretValue(key, "valeur-A", "DATABASE_URL", true);
const legacy = await encryptText(key, "valeur-A");

check("aller-retour avec liaison", (await decryptSecretValue(key, bound, "DATABASE_URL")) === "valeur-A");
check("ancien format (sans liaison) toujours lisible", (await decryptSecretValue(key, legacy, "DATABASE_URL")) === "valeur-A");
check("une valeur liée refuse un autre libellé (échange de valeurs détecté)", await rejects(decryptSecretValue(key, bound, "API_KEY")));
check("une valeur liée n'est pas lisible par l'ancien lecteur", await rejects(decryptText(key, bound)));
check("mauvaise clé : refus, liée ou non", (await rejects(decryptSecretValue(other, bound, "DATABASE_URL"))) && (await rejects(decryptSecretValue(other, legacy, "DATABASE_URL"))));
check("libellé sensible à la casse et aux espaces", (await rejects(decryptSecretValue(key, bound, "database_url"))) && (await rejects(decryptSecretValue(key, bound, "DATABASE_URL "))));
check("sans liaison demandée, le format reste l'ancien (compatible)", (await decryptText(key, await encryptSecretValue(key, "x", "L", false))) === "x");
check("réglage par défaut : écriture non liée tant que l'outil en ligne de commande n'est pas à jour", (await decryptText(key, await encryptSecretValue(key, "y", "L"))) === "y");
const t = bound.slice(0, -2) + (bound.endsWith("AA") ? "BB" : "AA");
check("texte chiffré altéré : refus", await rejects(decryptSecretValue(key, t, "DATABASE_URL")));
console.log(failed ? `\n${failed} test(s) en échec` : "\nTous les tests passent");
process.exit(failed ? 1 : 0);
