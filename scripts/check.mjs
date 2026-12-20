#!/usr/bin/env node
// Vérifie les fiches `extensions/*.json` et produit `index.json`, lu par Atlas.
//   node scripts/check.mjs          vérifie, et échoue si index.json n'est pas à jour
//   node scripts/check.mjs --write  vérifie et réécrit index.json
// Chaque paquet est téléchargé (ou lu dans packages/ s'il y est rangé), sa somme SHA-256
// comparée à la fiche, sa signature vérifiée avec la clé de l'éditeur (publishers/<éditeur>.json),
// et son manifeste (identifiant, version, engines.atlas) comparé à la version.
// blocklist.json : extensions (ou versions) retirées, qu'Atlas refuse et désactive.
// Aucune dépendance : Node 20 ou plus récent.
import { createHash } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { inflateRawSync } from "node:zlib";
import { verifyData } from "./minisign.mjs";

const RAW = "https://raw.githubusercontent.com/ibrahim-stitou/atlas-extensions/main/";
const MAX_SIZE = 256 * 1024 * 1024;
const ID = /^[a-z0-9][a-z0-9-]*\.[a-z0-9][a-z0-9-]*$/;
const VERSION = /^\d+\.\d+\.\d+([-+][\w.-]+)?$/;
const errors = [];
const fail = (file, msg) => errors.push(`${file} : ${msg}`);

/** Contenu d'une entrée d'une archive zip (méthodes « stocké » et « deflate »). */
export function zipEntry(buf, name) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("archive zip illisible");
  const count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  for (let n = 0; n < count; n++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) throw new Error("répertoire central illisible");
    const method = buf.readUInt16LE(p + 10);
    const size = buf.readUInt32LE(p + 20);
    const nameLen = buf.readUInt16LE(p + 28);
    const extra = buf.readUInt16LE(p + 30);
    const comment = buf.readUInt16LE(p + 32);
    const offset = buf.readUInt32LE(p + 42);
    const entry = buf.toString("utf8", p + 46, p + 46 + nameLen);
    if (entry === name) {
      const start = offset + 30 + buf.readUInt16LE(offset + 26) + buf.readUInt16LE(offset + 28);
      const data = buf.subarray(start, start + size);
      if (method === 0) return data;
      if (method === 8) return inflateRawSync(data);
      throw new Error(`méthode de compression ${method} non prise en charge`);
    }
    p += 46 + nameLen + extra + comment;
  }
  return null;
}

async function fetchPackage(url) {
  if (url.startsWith(RAW)) {
    const local = url.slice(RAW.length);
    if (existsSync(local)) return readFileSync(local);
  }
  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok) throw new Error(`téléchargement impossible (${res.status})`);
  if (!res.url.startsWith("https://")) throw new Error("redirection hors HTTPS");
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.length > MAX_SIZE) throw new Error("paquet trop volumineux");
  return buf;
}

const str = (v) => (typeof v === "string" ? v : "");
const readJson = (path) => {
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch (err) {
    fail(path, `JSON invalide : ${err.message}`);
    return undefined;
  }
};

// Clés des éditeurs.
const publishers = {};
for (const file of existsSync("publishers") ? readdirSync("publishers").filter((f) => f.endsWith(".json")).sort() : []) {
  const path = join("publishers", file);
  const p = readJson(path);
  if (!p) continue;
  const name = str(p.publisher);
  if (!/^[a-z0-9][a-z0-9-]*$/.test(name) || `${name}.json` !== file) fail(path, "publisher : nom de l'éditeur en minuscules, égal au nom du fichier");
  const raw = Buffer.from(str(p.publicKey), "base64");
  if (raw.length !== 42 || raw.toString("latin1", 0, 2) !== "Ed") fail(path, "publicKey : clé publique minisign (ligne « RW… ») attendue");
  else publishers[name] = p.publicKey;
}

// Liste de blocage.
const blocklist = [];
if (existsSync("blocklist.json")) {
  const list = readJson("blocklist.json");
  if (!Array.isArray(list)) fail("blocklist.json", "tableau attendu");
  for (const b of Array.isArray(list) ? list : []) {
    if (!ID.test(str(b?.id))) fail("blocklist.json", `id invalide : ${JSON.stringify(b?.id)}`);
    else if (!str(b.reason)) fail("blocklist.json", `${b.id} : raison (reason) obligatoire`);
    else if (b.versions !== undefined && (!Array.isArray(b.versions) || !b.versions.every((v) => VERSION.test(str(v))))) fail("blocklist.json", `${b.id} : versions x.y.z attendues`);
    else blocklist.push({ id: b.id, ...(b.versions ? { versions: b.versions } : {}), reason: b.reason });
  }
}
const files = readdirSync("extensions").filter((f) => f.endsWith(".json")).sort();
const extensions = [];
/** Fiches détaillées (details/<id>.json), tirées du paquet de la version la plus récente. */
const details = {};
const newest = (a, b) => {
  const p = (v) => v.split(/[.+-]/).slice(0, 3).map((n) => Number.parseInt(n, 10) || 0);
  const [x, y] = [p(a), p(b)];
  return x[0] - y[0] || x[1] - y[1] || x[2] - y[2];
};
for (const file of files) {
  const path = join("extensions", file);
  let e;
  try {
    e = JSON.parse(readFileSync(path, "utf8"));
  } catch (err) {
    fail(path, `JSON invalide : ${err.message}`);
    continue;
  }
  const id = str(e.id);
  if (!ID.test(id)) fail(path, "id : « éditeur.nom » en minuscules attendu");
  const publicKey = publishers[id.split(".")[0]];
  if (!publicKey) fail(path, `clé de l'éditeur absente : ajoutez publishers/${id.split(".")[0]}.json`);
  if (`${id}.json` !== file) fail(path, `le fichier doit s'appeler ${id}.json`);
  if (!str(e.displayName) || str(e.displayName).length > 80) fail(path, "displayName : 1 à 80 caractères");
  if (!str(e.description) || str(e.description).length > 300) fail(path, "description : 1 à 300 caractères");
  if (!/^https:\/\//.test(str(e.repository))) fail(path, "repository : URL HTTPS du code source attendue");
  if (e.categories !== undefined && (!Array.isArray(e.categories) || e.categories.length > 5 || e.categories.some((c) => typeof c !== "string")))
    fail(path, "categories : 5 textes au plus");
  if (e.screenshots !== undefined && (!Array.isArray(e.screenshots) || e.screenshots.length > 5 || !e.screenshots.every((u) => /^https:\/\/\S+\.(png|jpe?g|webp|gif)$/i.test(str(u)))))
    fail(path, "screenshots : 5 adresses HTTPS d'images (.png, .jpg, .webp, .gif) au plus");
  if (!Array.isArray(e.versions) || !e.versions.length) {
    fail(path, "versions : au moins une version");
    continue;
  }
  const seen = new Set();
  for (const v of e.versions) {
    const where = `${path} ${str(v?.version) || "?"}`;
    if (!VERSION.test(str(v?.version))) fail(where, "version : x.y.z attendu");
    if (seen.has(v.version)) fail(where, "version en double");
    seen.add(v.version);
    if (!/^https:\/\/\S+$/.test(str(v?.url))) fail(where, "url : HTTPS attendu");
    if (!/^[0-9a-f]{64}$/.test(str(v?.sha256))) fail(where, "sha256 : 64 caractères hexadécimaux en minuscules");
    if (!str(v?.engine)) fail(where, "engine : versions d'Atlas visées (engines.atlas du manifeste)");
    try {
      const buf = await fetchPackage(v.url);
      const sum = createHash("sha256").update(buf).digest("hex");
      if (sum !== v.sha256) fail(where, `somme SHA-256 différente : le paquet donne ${sum}`);
      if (!str(v.signature)) fail(where, "signature : signature minisign du paquet attendue (scripts/sign.mjs)");
      else if (publicKey && !verifyData(buf, v.signature, publicKey)) fail(where, "signature invalide pour la clé de l'éditeur");
      const raw = zipEntry(buf, "atlas-extension.json");
      if (!raw) throw new Error("atlas-extension.json absent du paquet");
      const m = JSON.parse(raw.toString("utf8").replace(/^\uFEFF/, ""));
      const got = `${str(m.publisher)}.${str(m.name)}`.toLowerCase();
      if (got !== id) fail(where, `le manifeste annonce ${got}`);
      if (str(m.version) !== v.version) fail(where, `le manifeste annonce la version ${str(m.version)}`);
      if (str(m.engines?.atlas) !== v.engine) fail(where, `engine : le manifeste demande ${str(m.engines?.atlas)}`);
      // Fiche détaillée : celle de la version la plus récente.
      if (!details[id] || newest(v.version, details[id].version) > 0) {
        const readme = zipEntry(buf, "README.md");
        details[id] = {
          id,
          version: v.version,
          readme: readme ? readme.toString("utf8").slice(0, 50000) : "",
          permissions: Array.isArray(m.permissions) ? m.permissions.filter((p) => typeof p === "string") : [],
          contributes: Object.keys(m.contributes ?? {}).sort(),
          main: typeof m.main === "string",
          license: str(m.license),
          screenshots: Array.isArray(e.screenshots) ? e.screenshots : [],
        };
      }
    } catch (err) {
      fail(where, err.message);
    }
  }
  extensions.push({
    id,
    displayName: e.displayName,
    description: e.description,
    ...(e.categories ? { categories: e.categories } : {}),
    repository: e.repository,
    versions: e.versions.map((v) => ({ version: v.version, url: v.url, sha256: v.sha256, engine: v.engine, signature: v.signature })),
  });
}

const index = JSON.stringify({ schema: 1, publishers, blocklist, extensions }, null, 2) + "\n";
if (errors.length) {
  console.error(errors.map((e) => `✗ ${e}`).join("\n"));
  process.exit(1);
}
const detailFiles = Object.fromEntries(Object.values(details).map((d) => [`${d.id}.json`, JSON.stringify(d, null, 2) + "\n"]));
const staleDetails = () => {
  const present = existsSync("details") ? readdirSync("details").filter((f) => f.endsWith(".json")) : [];
  return present.length !== Object.keys(detailFiles).length || Object.entries(detailFiles).some(([f, text]) => !existsSync(join("details", f)) || readFileSync(join("details", f), "utf8") !== text);
};
if (process.argv.includes("--write")) {
  writeFileSync("index.json", index);
  rmSync("details", { recursive: true, force: true });
  mkdirSync("details");
  for (const [f, text] of Object.entries(detailFiles)) writeFileSync(join("details", f), text);
  console.log(`index.json : ${extensions.length} extension(s)`);
} else if (!existsSync("index.json") || readFileSync("index.json", "utf8") !== index || staleDetails()) {
  console.error("✗ index.json ou details/ n'est pas à jour : lancez « node scripts/check.mjs --write »");
  process.exit(1);
} else {
  console.log(`✓ ${extensions.length} extension(s) vérifiée(s)`);
}
