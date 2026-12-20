#!/usr/bin/env node
// node scripts/sign.mjs keygen <fichier-secret>     crée une clé (secret hors du dépôt !) et affiche la clé publique
// node scripts/sign.mjs sign <fichier-secret> <paquet.atlasx>  affiche la signature à mettre dans la fiche
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { basename } from "node:path";
import { keygen, signData } from "./minisign.mjs";

const [cmd, secretFile, pkg] = process.argv.slice(2);
if (cmd === "keygen" && secretFile) {
  if (existsSync(secretFile)) throw new Error(`${secretFile} existe déjà`);
  const { publicKey, secret } = keygen();
  writeFileSync(secretFile, JSON.stringify(secret) + "\n", { mode: 0o600 });
  console.log(publicKey);
} else if (cmd === "sign" && secretFile && pkg) {
  const secret = JSON.parse(readFileSync(secretFile, "utf8"));
  process.stdout.write(JSON.stringify(signData(readFileSync(pkg), secret, `file:${basename(pkg)}`)) + "\n");
} else {
  console.error("usage : sign.mjs keygen <secret> | sign.mjs sign <secret> <paquet>");
  process.exit(2);
}
