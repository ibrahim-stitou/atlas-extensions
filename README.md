# Index des extensions Atlas

Le catalogue que la vue Extensions d'[Atlas](https://github.com/ibrahim-stitou/atlas) affiche :
un fichier par extension dans `extensions/`, et `index.json`, produit à partir de ces fichiers et
lu par Atlas. Aucun serveur : on ajoute ou met à jour une extension par pull request, et la CI
vérifie chaque paquet.

## Ajouter une extension, ou une version

0. Une seule fois par éditeur : créez votre clé de signature et déclarez sa partie publique.

   ```sh
   node scripts/sign.mjs keygen ~/cles/acme.secret.json   # gardez ce fichier secret, hors du dépôt
   ```

   puis ajoutez `publishers/acme.json` : `{ "publisher": "acme", "publicKey": "RW…" }`. Atlas retient
   cette clé à la première installation et refuse ensuite tout paquet signé par une autre.
1. Publiez le paquet `.atlasx` à une adresse HTTPS stable (par exemple une release GitHub de votre
   dépôt). Une version publiée ne change plus : pour corriger, publiez une nouvelle version.
2. Ajoutez ou complétez `extensions/<éditeur>.<nom>.json` :

   ```json
   {
     "id": "acme.hello",
     "displayName": "Bonjour",
     "description": "Ce que fait l'extension, en une ou deux phrases.",
     "categories": ["Exemples"],
     "repository": "https://github.com/acme/hello",
     "screenshots": ["https://raw.githubusercontent.com/acme/hello/main/docs/capture.png"],
     "versions": [
       {
         "version": "0.4.0",
         "url": "https://github.com/acme/hello/releases/download/v0.4.0/acme.hello-0.4.0.atlasx",
         "sha256": "…",
         "engine": ">=0.5.0",
         "signature": "untrusted comment: …"
       }
     ]
   }
   ```

   `sha256` est la somme du paquet (`sha256sum paquet.atlasx`, ou
   `Get-FileHash paquet.atlasx` sous Windows, en minuscules) ; `engine` reprend `engines.atlas`
   du manifeste. `signature` est la sortie de
   `node scripts/sign.mjs sign ~/cles/acme.secret.json paquet.atlasx` (signature minisign, que l'outil
   `minisign -S -H` produit aussi).
   `screenshots` (facultatif) : 5 images HTTPS au plus (PNG, JPEG, WebP ou GIF, 3 Mo au plus),
   montrées dans la fiche de l'extension.
3. Lancez `node scripts/check.mjs --write` (Node 20 ou plus récent, sans dépendance), puis ouvrez la
   pull request avec la fiche et `index.json`.

## Partager un serveur MCP, une compétence ou une commande Claude Code

Une extension sans code WebAssembly peut ne porter qu'un plugin Claude Code : Atlas l'affiche
dans la section « Pour Claude Code » de la vue Extensions, avec ce qu'elle apporte (relevé par la CI
dans le paquet et écrit dans `index.json`).

```
atlas-extension.json      { "publisher": "acme", "name": "docs-mcp", "version": "1.0.0",
                            "engines": { "atlas": ">=0.5.0" },
                            "contributes": { "claude": { "plugin": "claude" } } }
README.md
claude/.claude-plugin/plugin.json
claude/.mcp.json          serveurs MCP (fixez leur version : « npx -y paquet@1.2.3 »)
claude/skills/<nom>/SKILL.md
claude/commands/<nom>.md
claude/agents/<nom>.md
```

Le reste du parcours est le même : signature, fiche, pull request. À l'installation, Atlas demande
l'accord de l'utilisateur pour ajouter le plugin à Claude Code.

## Ce que la CI vérifie

- la fiche : identifiant `éditeur.nom` en minuscules égal au nom du fichier, nom, description, dépôt
  du code source en HTTPS, versions `x.y.z` sans doublon ;
- chaque paquet : téléchargé en HTTPS, sa somme SHA-256 égale à la fiche, son manifeste
  `atlas-extension.json` avec le même identifiant, la même version et le même `engines.atlas` ;
- la signature de chaque paquet, avec la clé publique de l'éditeur ;
- l'analyse automatique de chaque paquet (`scripts/analyse.mjs`) :
  - **binaires inattendus**, qui bloquent la publication : exécutable Windows, ELF ou Mach-O (reconnu à
    ses premiers octets, quelle que soit son extension), bibliothèque native (`.dll`, `.so`, `.dylib`,
    `.node`…), archive Java ; un paquet Atlas ne contient que du WebAssembly ;
  - **dépendances vulnérables**, qui bloquent aussi : les versions fixées dans `package-lock.json`,
    `Cargo.lock` et les serveurs MCP lancés par `npx` ou `uvx` (`.mcp.json`, `plugin.json`) sont
    comparées à la base [OSV](https://osv.dev). La CI repasse chaque lundi : une faille découverte après
    publication la fait échouer, jusqu'à une version corrigée ou l'ajout de la version touchée à
    `blocklist.json` ;
  - **points d'attention**, signalés dans la fiche d'Atlas sans bloquer : terminal, programme qui
    exécute n'importe quoi (`bash`, `python`, `node`…), plus de 5 domaines, droits sans code pour s'en
    servir, tous les outils d'un serveur MCP accordés sans demande, module WebAssembly non déclaré,
    scripts exécutables par Claude Code, serveur MCP sans version fixée ;
- `blocklist.json` : identifiants valides et raison renseignée ;
- `index.json` et `details/` : à jour avec les fiches. `details/<id>.json` (README, droits
  demandés et contributions de la version la plus récente, captures, points d'attention) alimente la fiche affichée par
  Atlas.

## Retirer une extension

`blocklist.json` liste les extensions (ou seulement certaines versions) retirées, avec la raison :

```json
[{ "id": "acme.hello", "versions": ["0.3.0"], "reason": "envoie les fichiers du projet à un tiers" }]
```

Atlas ne les propose plus, refuse de les installer, et désactive celles déjà installées en prévenant
l'utilisateur.

À l'installation, Atlas relit l'index, télécharge le paquet et refuse toute somme ou signature fausse, ou un
manifeste qui n'annonce pas l'identifiant et la version attendus. Les droits demandés par
l'extension sont montrés avant son activation, comme pour un paquet installé à la main.

Les exemples `acme.hello` et `acme.revue` viennent de
[`examples/extensions`](https://github.com/ibrahim-stitou/atlas/tree/main/examples/extensions) ;
leurs paquets sont rangés dans `packages/`.
