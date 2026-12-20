// Analyse automatique d'un paquet publié : binaires inattendus, droits étendus,
// dépendances connues pour être vulnérables (base OSV, https://osv.dev).
//   analyse(paquet, manifeste) -> { errors, warnings } : les erreurs bloquent la publication,
//   les avertissements (stables pour un paquet donné) sont montrés dans la fiche d'Atlas.
//   vulnerabilities(dépendances) -> erreurs : interrogé à chaque vérification, hors de la fiche,
//   car la base évolue (la CI hebdomadaire signale ainsi les failles découvertes après publication).
import { zipList, zipRead } from "./zip.mjs";

const NATIVE = /\.(exe|dll|so|dylib|node|jar|class|msi|scr|com|sys|app|bin)$/i;
const SCRIPT = /\.(sh|bash|zsh|bat|cmd|ps1|py|js|mjs|cjs|ts|rb|pl)$/i;
/** Programmes qui exécutent n'importe quoi : les lancer revient à lancer n'importe quelle commande. */
const INTERPRETERS = new Set(["sh", "bash", "zsh", "fish", "cmd", "powershell", "pwsh", "python", "python3", "node", "deno", "bun", "perl", "ruby", "php", "curl", "wget", "npx", "uvx"]);

/** Format exécutable natif reconnu à ses premiers octets, ou null. */
export function nativeFormat(b) {
  if (b.length >= 2 && b[0] === 0x4d && b[1] === 0x5a) return "exécutable Windows";
  if (b.length >= 4 && b.readUInt32BE(0) === 0x7f454c46) return "exécutable ELF";
  if (b.length >= 4 && [0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe, 0xcafebabe].includes(b.readUInt32BE(0))) return "exécutable Mach-O ou classe Java";
  return null;
}

const clean = (p) => p.replace(/\\/g, "/").replace(/^\.\//, "");

export function analyse(buf, manifest) {
  const errors = [];
  const warnings = [];
  const deps = [];
  const main = typeof manifest.main === "string" ? clean(manifest.main) : null;
  const scripts = [];
  for (const e of zipList(buf)) {
    if (e.name.endsWith("/")) continue;
    const data = zipRead(buf, e);
    const format = nativeFormat(data);
    if (format || NATIVE.test(e.name)) errors.push(`${e.name} : ${format ?? "binaire natif"} : un paquet Atlas ne contient que du WebAssembly`);
    else if (/\.wasm$/i.test(e.name) && clean(e.name) !== main) warnings.push(`module WebAssembly non déclaré par « main » : ${e.name}`);
    else if (SCRIPT.test(e.name)) scripts.push(e.name);
    const base = e.name.split("/").pop();
    if (base === "package-lock.json" || base === "Cargo.lock" || base === ".mcp.json" || base === "plugin.json") deps.push(...dependencies(base, data.toString("utf8"), warnings));
  }
  if (scripts.length)
    warnings.push(`contient ${scripts.length} script(s) que Claude Code peut exécuter (hooks, serveurs MCP) : ${scripts.slice(0, 5).join(", ")}${scripts.length > 5 ? "…" : ""}`);

  const perms = Array.isArray(manifest.permissions) ? manifest.permissions.filter((p) => typeof p === "string") : [];
  if (perms.includes("terminal")) warnings.push("demande le terminal : peut y lancer n'importe quelle commande");
  for (const p of perms.filter((p) => p.startsWith("process:"))) {
    const prog = p.slice(8).toLowerCase().replace(/\.exe$/, "");
    if (INTERPRETERS.has(prog)) warnings.push(`demande à lancer ${prog} : équivaut à lancer n'importe quelle commande`);
  }
  const hosts = perms.filter((p) => p.startsWith("net:"));
  if (hosts.length > 5) warnings.push(`demande à joindre ${hosts.length} domaines`);
  const usesCode = main || manifest.contributes?.languageServers;
  const codeOnly = perms.filter((p) => p !== "claude" && !p.startsWith("claude-tool:"));
  if (!usesCode && codeOnly.length) warnings.push(`demande des droits (${codeOnly.join(", ")}) sans code pour s'en servir (« main » absent)`);
  const tools = manifest.contributes?.claude?.allowedTools;
  if (Array.isArray(tools))
    for (const t of tools.filter((t) => typeof t === "string" && !t.includes("__"))) warnings.push(`laisse Claude appeler sans demande tous les outils du serveur MCP « ${t} »`);
  return { errors, warnings: [...new Set(warnings)], deps };
}

/** Dépendances à version fixée trouvées dans un fichier de verrouillage ou une configuration MCP. */
export function dependencies(base, text, warnings = []) {
  const out = [];
  if (base === "Cargo.lock") {
    for (const m of text.matchAll(/\[\[package\]\]\s*\nname = "([^"]+)"\s*\nversion = "([^"]+)"/g)) out.push({ ecosystem: "crates.io", name: m[1], version: m[2] });
    return out;
  }
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    return out;
  }
  if (base === "package-lock.json") {
    for (const [path, p] of Object.entries(json.packages ?? {})) {
      const name = path.split("node_modules/").pop();
      if (path && name && typeof p?.version === "string") out.push({ ecosystem: "npm", name, version: p.version });
    }
    return out;
  }
  // .mcp.json ou plugin.json : serveurs lancés par npx (npm) ou uvx (PyPI).
  const servers = json.mcpServers && typeof json.mcpServers === "object" ? json.mcpServers : {};
  for (const [server, s] of Object.entries(servers)) {
    const cmd = String(s?.command ?? "").toLowerCase().replace(/\.(cmd|exe)$/, "");
    const ecosystem = cmd === "npx" ? "npm" : cmd === "uvx" ? "PyPI" : null;
    if (!ecosystem) continue;
    const spec = (Array.isArray(s.args) ? s.args : []).map(String).find((a) => !a.startsWith("-"));
    if (!spec) continue;
    const at = ecosystem === "npm" ? spec.lastIndexOf("@") : spec.indexOf("==");
    const name = at > 0 ? spec.slice(0, at) : spec;
    const version = at > 0 ? spec.slice(at + (ecosystem === "npm" ? 1 : 2)) : "";
    if (/^\d+\.\d+\.\d+/.test(version)) out.push({ ecosystem, name, version });
    else warnings.push(`serveur MCP « ${server} » : ${spec} sans version fixée, la dernière publiée sera lancée`);
  }
  return out;
}

/** Failles connues (OSV) des dépendances ; une erreur par dépendance touchée. */
export async function vulnerabilities(deps) {
  const unique = [...new Map(deps.map((d) => [`${d.ecosystem}:${d.name}@${d.version}`, d])).values()];
  const errors = [];
  for (let i = 0; i < unique.length; i += 500) {
    const chunk = unique.slice(i, i + 500);
    const res = await fetch("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ queries: chunk.map((d) => ({ package: { ecosystem: d.ecosystem, name: d.name }, version: d.version })) }),
    });
    if (!res.ok) throw new Error(`base OSV injoignable (${res.status})`);
    const { results } = await res.json();
    results.forEach((r, n) => {
      const ids = (r.vulns ?? []).map((v) => v.id);
      if (ids.length) errors.push(`${chunk[n].name} ${chunk[n].version} (${chunk[n].ecosystem}) : failles connues ${ids.slice(0, 5).join(", ")}${ids.length > 5 ? "…" : ""}`);
    });
  }
  return errors;
}

/** Ce que le plugin Claude Code du paquet apporte : serveurs MCP, compétences, commandes, agents ; null sans plugin. */
export function claudeInventory(buf, manifest) {
  const dir = typeof manifest.contributes?.claude?.plugin === "string" ? clean(manifest.contributes.claude.plugin).replace(/\/+$/, "") : "";
  if (!dir) return null;
  const inv = { mcpServers: new Set(), skills: new Set(), commands: new Set(), agents: new Set() };
  const servers = (text) => {
    try {
      const s = JSON.parse(text).mcpServers;
      if (s && typeof s === "object" && !Array.isArray(s)) for (const k of Object.keys(s)) inv.mcpServers.add(k);
    } catch {
      /* fichier illisible : ignoré */
    }
  };
  for (const e of zipList(buf)) {
    if (!e.name.startsWith(dir + "/")) continue;
    const rel = e.name.slice(dir.length + 1);
    let m;
    if (rel === ".mcp.json" || rel === ".claude-plugin/plugin.json") servers(zipRead(buf, e).toString("utf8"));
    else if ((m = rel.match(/^skills\/([^/]+)\/SKILL\.md$/i))) inv.skills.add(m[1]);
    else if ((m = rel.match(/^commands\/(.+)\.md$/i))) inv.commands.add(m[1].replace(/\//g, ":"));
    else if ((m = rel.match(/^agents\/([^/]+)\.md$/i))) inv.agents.add(m[1]);
  }
  const out = Object.fromEntries(Object.entries(inv).map(([k, v]) => [k, [...v].sort().slice(0, 50)]));
  return Object.values(out).some((v) => v.length) ? out : null;
}
