#!/usr/bin/env node
/**
 * CI validator for quadratic-agi i18n catalogs (pt-BR default + en-US).
 * Zero external dependencies (Node.js built-ins only).
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

const CATALOG_DIRS = [
  "locales",
];

const SOURCE_DIRS = [
  "scripts",
  "arkhe/crates/arkhe-core/src",
];

const FORBIDDEN_PT_PT_TERMS = {
  consola: "console",
  paragem: "parada",
  "ecrã": "tela",
  registo: "registro",
  artefacto: "artefato",
  ficheiro: "arquivo",
  ficheiros: "arquivos",
  utilizador: "usuário",
  "secção": "seção",
  "acção": "ação",
  "actualização": "atualização",
  actualizar: "atualizar",
  "canónico": "canônico",
  "monotónico": "monotônico",
  descodificado: "decodificado",
  descodificados: "decodificados",
  "de facto": "de fato",
  controlo: "controle",
  registado: "registrado",
};

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function extractPlaceholders(str) {
  const matches = str.match(/\{[a-zA-Z0-9_]+\}/g) || [];
  return [...new Set(matches)].sort();
}

function collectSourceFiles(dirPath, out = []) {
  if (!fs.existsSync(dirPath)) return out;
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      collectSourceFiles(full, out);
    } else if (entry.isFile() && /\.(rs|py|ts|js|mjs)$/i.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

function extractReferencedKeys(source) {
  const keys = new Set();
  const patterns = [
    /\bt\(\s*"([^"]+)"/g,
    /\bt_fmt\(\s*"([^"]+)"/g,
    /\barkhe_l10n::(?:t|t_fmt)\(\s*"([^"]+)"/g,
    /\barkhe_l10n::(?:t_for|t_fmt_for)\(\s*[^,]+,\s*"([^"]+)"/g,
    /"(invariant\.INV-ARKHE-\d+\.(?:title|description))"/g,
  ];
  for (const re of patterns) {
    let m;
    while ((m = re.exec(source)) !== null) {
      keys.add(m[1]);
    }
  }
  return keys;
}

function main() {
  const errors = [];
  const allKeys = new Set();

  for (const relDir of CATALOG_DIRS) {
    const ptPath = path.join(REPO_ROOT, relDir, "pt-BR.json");
    const enPath = path.join(REPO_ROOT, relDir, "en-US.json");

    if (!fs.existsSync(ptPath)) {
      errors.push(`Missing pt-BR catalog: ${relDir}/pt-BR.json`);
      continue;
    }
    if (!fs.existsSync(enPath)) {
      errors.push(`Missing en-US catalog: ${relDir}/en-US.json`);
      continue;
    }

    const pt = JSON.parse(fs.readFileSync(ptPath, "utf8"));
    const en = JSON.parse(fs.readFileSync(enPath, "utf8"));

    for (const k of Object.keys(pt)) {
      allKeys.add(k);
      if (!(k in en)) errors.push(`[${relDir}] Key "${k}" missing in en-US.json`);
    }
    for (const k of Object.keys(en)) {
      if (!(k in pt)) errors.push(`[${relDir}] Key "${k}" missing in pt-BR.json`);
    }

    for (const k of Object.keys(pt)) {
      if (!(k in en)) continue;
      if (typeof pt[k] !== "string" || pt[k].trim() === "") {
        errors.push(`[${relDir}] Empty pt-BR value for "${k}"`);
      }
      if (typeof en[k] !== "string" || en[k].trim() === "") {
        errors.push(`[${relDir}] Empty en-US value for "${k}"`);
      }
      if (JSON.stringify(extractPlaceholders(pt[k])) !== JSON.stringify(extractPlaceholders(en[k]))) {
        errors.push(`[${relDir}] Placeholder mismatch for "${k}"`);
      }
      for (const [term, replacement] of Object.entries(FORBIDDEN_PT_PT_TERMS)) {
        const re = new RegExp(`(?<![\\p{L}\\p{N}_])${escapeRegex(term)}(?![\\p{L}\\p{N}_])`, "iu");
        const m = re.exec(pt[k]);
        if (m) {
          errors.push(`[${relDir}] Forbidden pt-PT term "${m[0]}" in pt-BR key "${k}"; use "${replacement}"`);
        }
      }
    }
  }

  for (const relDir of SOURCE_DIRS) {
    for (const filePath of collectSourceFiles(path.join(REPO_ROOT, relDir))) {
      const content = fs.readFileSync(filePath, "utf8");
      for (const key of extractReferencedKeys(content)) {
        if (!allKeys.has(key)) {
          errors.push(`[${path.relative(REPO_ROOT, filePath)}] Missing i18n key "${key}"`);
        }
      }
    }
  }

  if (errors.length > 0) {
    console.error(`i18n catalog check FAILED with ${errors.length} error(s):`);
    for (const err of errors) console.error(`  - ${err}`);
    process.exit(1);
  }
  console.log(`i18n catalog check PASSED: ${allKeys.size} key(s) verified with 100% pt-BR/en-US parity and 0 pt-PT terms.`);
}

main();
