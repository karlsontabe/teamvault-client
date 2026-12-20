# Team Vault — code client

Ce dépôt contient le code de [Team Vault](https://teamvault.fr) qui s'exécute **chez vous** : le chiffrement dans le navigateur et la ligne de commande `tv`. Il est publié pour être **lu et vérifié**.

## Ce que contient ce dépôt

| Fichier | Rôle |
|---|---|
| `src/lib/crypto.ts` | Clés de coffre aléatoires de 256 bits, chiffrement AES-256-GCM (Web Crypto), encodages |
| `src/lib/member-crypto.ts` | Clés des membres, phrase de chiffrement (Argon2id : 32 Mio, 3 passes, 1 voie), ECDH P-256 |
| `src/lib/hybrid-seal.ts` | Enveloppe hybride post-quantique : ECDH P-256 + ML-KEM-768 (FIPS 203) |
| `src/lib/link-passphrase.ts` | Protection d'un lien de partage par phrase de passe |
| `src/lib/secret-format.ts` | Format d'un secret avant chiffrement |
| `src/lib/keystore.ts` | Stockage local des clés |
| `cli/tv.mjs` | La ligne de commande, un seul fichier sans dépendance |
| `scripts/pq-test.mjs` | Tests de l'enveloppe hybride (sans serveur ni base) |
| `scripts/recovery-test.mjs` | Tests de la clé de récupération (sans serveur ni base) |
| `scripts/bound-secret-test.mjs` | Tests de la liaison entre la valeur d'un secret et son libellé (sans serveur ni base) |

## Ce qu'il ne contient pas

Le serveur, la base de données, l'interface et l'historique du dépôt privé. Ce code est donc **celui qui touche à vos secrets**, pas l'application entière.

## Lancer les tests

Node.js 22.6 ou plus :

```bash
npm install
npm test
```

## Vérifier la ligne de commande

Le fichier servi par le site est exactement `cli/tv.mjs`. Comparez les empreintes SHA-256 :

```bash
curl -fsSL https://teamvault.fr/tv.mjs | sha256sum
sha256sum cli/tv.mjs
```

Empreinte attendue pour cette version : `61278c445fbe5102ffad5e3b222e4a591bda07134be46a7cc5eeaeb4bcbb3047` (aussi affichée sur la page [/cli](https://teamvault.fr/cli)). Les empreintes de tous les fichiers de ce dépôt sont dans `SHA256SUMS` (`sha256sum -c SHA256SUMS`, fins de ligne LF).

## Les limites, dites franchement

- **Le code du navigateur** que vous exécutez sur teamvault.fr est compilé à partir de l'application complète, qui n'est pas publiée ici. Ce dépôt permet de **lire** le chiffrement ; il ne **prouve pas** que le code servi est identique octet pour octet.
- **Aucun audit indépendant** n'a été réalisé. Lisez le code, signalez ce qui vous paraît faux.
- Pour la page de sécurité complète, y compris les limites : [teamvault.fr/securite](https://teamvault.fr/securite).

## Licence

[PolyForm Shield 1.0.0](LICENSE) : vous pouvez lire, auditer, exécuter et modifier ce code, y compris pour votre usage, mais **pas** l'employer pour proposer un produit ou un service qui concurrence Team Vault. Les dépendances (`@noble/hashes`, `@noble/post-quantum`) restent sous leur propre licence.

## Signaler un problème

Écrivez à l'éditeur (adresse dans les [mentions légales](https://teamvault.fr/mentions-legales)). Merci de laisser un délai raisonnable avant toute divulgation publique.
