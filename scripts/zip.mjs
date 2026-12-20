// Lecture d'archives zip (paquets .atlasx), sans dépendance.
import { inflateRawSync } from "node:zlib";

/** Entrées d'une archive zip : nom, méthode, taille compressée, position de l'en-tête local. */
export function zipList(buf) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("archive zip illisible");
  const count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  const out = [];
  for (let n = 0; n < count; n++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) throw new Error("répertoire central illisible");
    const nameLen = buf.readUInt16LE(p + 28);
    out.push({
      name: buf.toString("utf8", p + 46, p + 46 + nameLen),
      method: buf.readUInt16LE(p + 10),
      size: buf.readUInt32LE(p + 20),
      offset: buf.readUInt32LE(p + 42),
    });
    p += 46 + nameLen + buf.readUInt16LE(p + 30) + buf.readUInt16LE(p + 32);
  }
  return out;
}

/** Contenu d'une entrée listée par `zipList` (méthodes « stocké » et « deflate »). */
export function zipRead(buf, e) {
  const start = e.offset + 30 + buf.readUInt16LE(e.offset + 26) + buf.readUInt16LE(e.offset + 28);
  const data = buf.subarray(start, start + e.size);
  if (e.method === 0) return data;
  if (e.method === 8) return inflateRawSync(data);
  throw new Error(`méthode de compression ${e.method} non prise en charge`);
}

/** Contenu de l'entrée `name` d'une archive zip, ou null. */
export function zipEntry(buf, name) {
  const e = zipList(buf).find((x) => x.name === name);
  return e ? zipRead(buf, e) : null;
}
