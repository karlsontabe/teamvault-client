# Team Vault CLI

Utilisez vos coffres [Team Vault](https://www.teamvault.fr) comme variables d'environnement, depuis un terminal. Aucune
dépendance, Node 18 ou plus. Le déchiffrement se fait sur votre machine : le serveur ne voit jamais les clés.

```bash
npm install -g team-vault-cli     # ou : npx team-vault-cli …
```

## Avec votre compte (recommandé)

```bash
tv login                          # affiche un code et une empreinte ; approuvez dans le navigateur
tv vaults                         # coffres auxquels cette machine a accès
tv pull "Mon coffre" --out .env   # écrit un fichier .env (refuse d'écraser sans --force)
tv run  "Mon coffre" -- npm start # lance une commande avec les secrets, sans écrire de fichier
tv set  "Mon coffre" API_KEY      # ajoute un secret (valeur demandée sans s'afficher) ; --force pour remplacer
tv set  "Mon coffre" --env .env   # importe un fichier .env
tv set  "Mon coffre" "Compte OVH" --account --username moi@exemple.fr
tv rm   "Mon coffre" API_KEY      # supprime (confirmation, ou --yes)
tv whoami
tv logout                         # déconnecte et révoque cette machine
```

`set` et `rm` demandent un droit d'écriture, donné **coffre par coffre** dans le navigateur (*Sécurité du compte > Accès aux coffres >
« Peut aussi écrire »*). Par défaut une machine ne fait que lire. Pour un mot de passe, ne l'écrivez pas dans la commande (il resterait
dans l'historique du terminal) : laissez `tv` le demander, ou passez-le par l'entrée standard (`cat cle.pem | tv set "Mon coffre" SSH_KEY`).

1. `tv login` crée une paire de clés **sur votre machine** et affiche une adresse du type `…/cli/ABCD-EF23` avec une **empreinte**.
2. Ouvrez l'adresse, comparez le code et l'empreinte avec ceux du terminal, puis approuvez.
3. Dans le navigateur, **cochez les coffres** que cette machine peut lire : leur clé est chiffrée pour la clé publique de la machine.
4. La connexion dure 90 jours. Vous pouvez la révoquer à tout moment dans *Sécurité du compte > Ligne de commande*.

Les identifiants sont enregistrés dans `~/.config/team-vault/credentials.json` (ou `%APPDATA%\team-vault` sous Windows), en lecture
réservée à votre compte. Ils contiennent la clé privée de la machine et un jeton : ne les copiez pas, ne les versionnez pas.

## Avec un lien de partage (sans compte)

```bash
tv pull "https://…/s/<jeton>#k=<clé>"
tv pull "https://…/s/<jeton>#p=<…>" --passphrase "…"   # lien protégé par une phrase de passe
```

Mettez toujours le lien **entre guillemets** (le `#` a un sens pour le terminal). Un lien à usage unique est détruit à la première lecture.

## Options

| Option | Effet |
|---|---|
| `--out <fichier>` | fichier à écrire (défaut `.env`) |
| `--all` | inclut aussi les comptes (identifiant / mot de passe) |
| `--force` | remplace le fichier (`pull`) ou le secret (`set`) s'il existe |
| `--env <fichier>` | importe un fichier .env (`set`) |
| `--account` | enregistre un compte (identifiant, mot de passe) au lieu d'un secret (`set`) |
| `--username <id>`, `--url <adresse>` | identifiant et site du compte (`set --account`) |
| `--yes` | pas de confirmation (`rm`) |
| `--server <url>` | adresse du service (défaut : celle de Team Vault, ou variable `TV_SERVER`) |
| `--name <nom>` | nom de la machine pour `tv login` |
| `--passphrase <p>` | phrase de passe d'un lien (ou variable `TV_PASSPHRASE`) |
