# Index des extensions Atlas

Le catalogue que la vue Extensions d'[Atlas](https://github.com/ibrahim-stitou/atlas) affiche :
un fichier par extension dans `extensions/`, et `index.json`, produit à partir de ces fichiers et
lu par Atlas. Aucun serveur : on ajoute ou met à jour une extension par pull request, et la CI
vérifie chaque paquet.

## Ajouter une extension, ou une version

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
     "versions": [
       {
         "version": "0.4.0",
         "url": "https://github.com/acme/hello/releases/download/v0.4.0/acme.hello-0.4.0.atlasx",
         "sha256": "…",
         "engine": ">=0.5.0"
       }
     ]
   }
   ```

   `sha256` est la somme du paquet (`sha256sum paquet.atlasx`, ou
   `Get-FileHash paquet.atlasx` sous Windows, en minuscules) ; `engine` reprend `engines.atlas`
   du manifeste.
3. Lancez `node scripts/check.mjs --write` (Node 20 ou plus récent, sans dépendance), puis ouvrez la
   pull request avec la fiche et `index.json`.

## Ce que la CI vérifie

- la fiche : identifiant `éditeur.nom` en minuscules égal au nom du fichier, nom, description, dépôt
  du code source en HTTPS, versions `x.y.z` sans doublon ;
- chaque paquet : téléchargé en HTTPS, sa somme SHA-256 égale à la fiche, son manifeste
  `atlas-extension.json` avec le même identifiant, la même version et le même `engines.atlas` ;
- `index.json` : à jour avec les fiches.

À l'installation, Atlas relit l'index, télécharge le paquet et refuse toute somme différente, ou un
manifeste qui n'annonce pas l'identifiant et la version attendus. Les droits demandés par
l'extension sont montrés avant son activation, comme pour un paquet installé à la main.

Les exemples `acme.hello` et `acme.revue` viennent de
[`examples/extensions`](https://github.com/ibrahim-stitou/atlas/tree/main/examples/extensions) ;
leurs paquets sont rangés dans `packages/`.
