// Signatures minisign (Ed25519, paquet préhaché en BLAKE2b-512), lues aussi par Atlas.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from "node:crypto";

const b64url = (b) => Buffer.from(b).toString("base64url");
const publicKeyObject = (pk) => createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: b64url(pk) }, format: "jwk" });

/** Nouvelle clé : { publicKey (ligne minisign « RW… »), secret (à garder hors du dépôt) }. */
export function keygen() {
  const { privateKey } = generateKeyPairSync("ed25519");
  const jwk = privateKey.export({ format: "jwk" });
  const keyId = randomBytes(8);
  const pk = Buffer.from(jwk.x, "base64url");
  return { publicKey: Buffer.concat([Buffer.from("Ed"), keyId, pk]).toString("base64"), secret: { keyId: keyId.toString("hex"), d: jwk.d, x: jwk.x } };
}

/** Signature minisign (texte complet) de `data` par la clé secrète `secret`. */
export function signData(data, secret, comment) {
  const key = createPrivateKey({ key: { kty: "OKP", crv: "Ed25519", d: secret.d, x: secret.x }, format: "jwk" });
  const keyId = Buffer.from(secret.keyId, "hex");
  const hash = createHash("blake2b512").update(data).digest();
  const sig = sign(null, hash, key);
  const trusted = comment.replace(/[\r\n]/g, " ");
  const global = sign(null, Buffer.concat([sig, Buffer.from(trusted)]), key);
  return [
    `untrusted comment: signature from atlas-extensions`,
    Buffer.concat([Buffer.from("ED"), keyId, sig]).toString("base64"),
    `trusted comment: ${trusted}`,
    global.toString("base64"),
    "",
  ].join("\n");
}

/** La signature `text` de `data` est-elle valide pour la clé publique `publicKey` (« RW… ») ? */
export function verifyData(data, text, publicKey) {
  const pkRaw = Buffer.from(publicKey.trim(), "base64");
  if (pkRaw.length !== 42 || pkRaw.toString("latin1", 0, 2) !== "Ed") throw new Error("clé publique minisign illisible");
  const lines = String(text).split(/\r?\n/);
  const sigRaw = Buffer.from(lines[1] ?? "", "base64");
  if (sigRaw.length !== 74 || sigRaw.toString("latin1", 0, 2) !== "ED") throw new Error("signature minisign illisible (préhachée « ED » attendue)");
  if (!sigRaw.subarray(2, 10).equals(pkRaw.subarray(2, 10))) throw new Error("signature faite avec une autre clé");
  const trusted = (lines[2] ?? "").replace(/^trusted comment: /, "");
  const key = publicKeyObject(pkRaw.subarray(10));
  const sig = sigRaw.subarray(10);
  const hash = createHash("blake2b512").update(data).digest();
  return verify(null, hash, key, sig) && verify(null, Buffer.concat([sig, Buffer.from(trusted)]), key, Buffer.from(lines[3] ?? "", "base64"));
}
