#!/usr/bin/env node
// CRA Attest CLI (Zero external dependencies, Node.js >= 20, MIT License).

import fs from "node:fs";
import path from "node:path";
import {
  buildOsvBatchPayload,
  diffCisaKev,
  fetchCisaKev,
  generateEd25519Keypair,
  generateEnisaEarlyWarningDraft,
  parseInputToCycloneDx,
  parseOsvBatchResponse,
  queryOsvBatch,
  scoreCraReadiness,
  signCycloneDx,
  verifyCycloneDx,
} from "../src/index.mjs";

const ALLOWED_FLAGS = new Set([
  "input",
  "format",
  "name",
  "out",
  "out-dir",
  "key",
  "key-id",
  "pub-key",
  "kev-file",
  "live-kev",
  "osv-file",
  "live-osv",
  "window-hours",
  "now",
  "timestamp",
  "out-draft-json",
  "out-draft-md",
  "help",
  "h",
]);

function parseArgs(argv) {
  const args = Object.create(null);
  args._ = [];
  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok.startsWith("--") || tok === "-h") {
      const key = tok.startsWith("--") ? tok.slice(2) : "h";
      if (!ALLOWED_FLAGS.has(key)) {
        throw new Error(`Unknown option: --${key}`);
      }
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        args[key] = true;
      } else {
        args[key] = next;
        i += 1;
      }
    } else {
      args._.push(tok);
    }
  }
  return args;
}

function writeJson(filePath, obj) {
  fs.mkdirSync(path.dirname(path.resolve(filePath)), { recursive: true });
  fs.writeFileSync(filePath, `${JSON.stringify(obj, null, 2)}\n`, "utf8");
}

function usage() {
  console.error(
    [
      "Usage: cra-attest <command> [options]",
      "",
      "Commands:",
      "  generate     --input <lockfile|cdx> [--format auto] [--name <app>] [--timestamp <iso>] [--out <sbom.json>]",
      "  keygen       --out-dir <dir> [--key-id <kid>]",
      "  sign         --input <sbom.json> [--key <priv.jwk.json>] [--key-id <kid>] [--out <signed.json>]",
      "  verify       --input <signed.json> [--pub-key <pub.jwk.json>]",
      "  score        --input <lockfile|cdx> [--format auto] [--pub-key <pub.jwk.json>] [--out <report.json>]",
      "  check-feeds  --input <lockfile|cdx> [--format auto] [--kev-file <f>|--live-kev] [--osv-file <f>|--live-osv]",
      "               [--window-hours 24] [--now <iso>] [--out-draft-json <f>] [--out-draft-md <f>]",
    ].join("\n")
  );
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const cmd = args._[0];

  if (!cmd || args.help || args.h) {
    usage();
    process.exit(cmd ? 0 : 1);
  }

  if (cmd === "generate") {
    if (!args.input) throw new Error("--input is required");
    const text = fs.readFileSync(args.input, "utf8");
    const { format, sbom } = parseInputToCycloneDx(text, {
      format: args.format || "auto",
      filename: path.basename(args.input),
      appName: args.name || path.basename(args.input),
      timestamp: args.timestamp || "",
    });
    if (args.out) {
      writeJson(args.out, sbom);
      console.log(JSON.stringify({ ok: true, format, components: sbom.components.length, out: args.out }));
    } else {
      process.stdout.write(`${JSON.stringify(sbom, null, 2)}\n`);
    }
    return;
  }

  if (cmd === "keygen") {
    const outDir = args["out-dir"] || "./cra-keys";
    const keyId = args["key-id"] || "cra-attest-ed25519-k1";
    fs.mkdirSync(outDir, { recursive: true });
    const { publicJwk, privateJwk } = generateEd25519Keypair({ keyId });
    const privPath = path.join(outDir, "private.jwk.json");
    const pubPath = path.join(outDir, "public.jwk.json");
    fs.writeFileSync(privPath, `${JSON.stringify(privateJwk, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
    fs.writeFileSync(pubPath, `${JSON.stringify(publicJwk, null, 2)}\n`, "utf8");
    console.log(
      JSON.stringify({
        ok: true,
        keyId,
        privateKeyPath: privPath,
        publicKeyPath: pubPath,
        reminder: "Store private.jwk.json ONLY in local HSM or CI secrets. Never upload private keys to any server.",
      })
    );
    return;
  }

  if (cmd === "sign") {
    if (!args.input) throw new Error("--input is required");
    const sbom = JSON.parse(fs.readFileSync(args.input, "utf8"));
    let privRaw;
    if (args.key) {
      privRaw = fs.readFileSync(args.key, "utf8");
    } else if (process.env.CRA_VAULT_PRIVATE_JWK) {
      privRaw = process.env.CRA_VAULT_PRIVATE_JWK;
    } else {
      throw new Error("Missing private key: pass --key <priv.jwk.json> or set CRA_VAULT_PRIVATE_JWK env var.");
    }
    const signed = signCycloneDx(sbom, JSON.parse(privRaw), args["key-id"] || "");
    const outPath = args.out || args.input;
    writeJson(outPath, signed);
    console.log(JSON.stringify({ ok: true, keyId: signed.signature.keyId, out: outPath }));
    return;
  }

  if (cmd === "verify") {
    if (!args.input) throw new Error("--input is required");
    const signed = JSON.parse(fs.readFileSync(args.input, "utf8"));
    const pub = args["pub-key"] ? JSON.parse(fs.readFileSync(args["pub-key"], "utf8")) : null;
    const res = verifyCycloneDx(signed, pub);
    console.log(JSON.stringify(res, null, 2));
    if (!res.valid) process.exit(2);
    return;
  }

  if (cmd === "score") {
    if (!args.input) throw new Error("--input is required");
    const text = fs.readFileSync(args.input, "utf8");
    const pub = args["pub-key"] ? JSON.parse(fs.readFileSync(args["pub-key"], "utf8")) : null;

    // Verify DSSEv1 PAE Ed25519 signature against the unmodified raw CycloneDX JSON BEFORE scrubbing/normalizing
    let rawSigStatus = null;
    const trimmed = text.trim();
    if (trimmed.startsWith("{")) {
      try {
        const rawDoc = JSON.parse(trimmed);
        if (rawDoc && rawDoc.bomFormat === "CycloneDX" && rawDoc.signature) {
          rawSigStatus = verifyCycloneDx(rawDoc, pub);
        }
      } catch {
        // Defer JSON error reporting to parseInputToCycloneDx
      }
    }

    const { sbom } = parseInputToCycloneDx(text, {
      format: args.format || "auto",
      filename: path.basename(args.input),
      appName: args.name || path.basename(args.input),
    });
    const sigStatus = rawSigStatus ?? (sbom.signature ? verifyCycloneDx(sbom, pub) : null);
    const report = scoreCraReadiness(sbom, { signatureStatus: sigStatus });
    if (args.out) {
      writeJson(args.out, report);
      console.log(JSON.stringify({ ok: true, score: report.score, grade: report.grade, out: args.out }));
    } else {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    }
    return;
  }

  if (cmd === "check-feeds") {
    if (!args.input) throw new Error("--input is required");
    const text = fs.readFileSync(args.input, "utf8");
    const { sbom } = parseInputToCycloneDx(text, {
      format: args.format || "auto",
      filename: path.basename(args.input),
      appName: args.name || path.basename(args.input),
    });
    const windowHours = args["window-hours"] ? Number(args["window-hours"]) : 24;
    const nowIso = args.now || new Date().toISOString();

    let kevDiff = null;
    if (args["kev-file"]) {
      const catalog = JSON.parse(fs.readFileSync(args["kev-file"], "utf8"));
      kevDiff = diffCisaKev(sbom, catalog, { windowHours, nowIso });
    } else if (args["live-kev"]) {
      const catalog = await fetchCisaKev();
      kevDiff = diffCisaKev(sbom, catalog, { windowHours, nowIso });
    }

    let osvResult = null;
    if (args["osv-file"]) {
      const rawOsv = JSON.parse(fs.readFileSync(args["osv-file"], "utf8"));
      const { indexMap } = buildOsvBatchPayload(sbom);
      osvResult = parseOsvBatchResponse(indexMap, rawOsv);
    } else if (args["live-osv"]) {
      osvResult = await queryOsvBatch(sbom);
    }

    const draft = generateEnisaEarlyWarningDraft({ sbom, kevDiff, osvResult, nowIso });
    if (args["out-draft-json"]) writeJson(args["out-draft-json"], draft.json);
    if (args["out-draft-md"]) {
      fs.mkdirSync(path.dirname(path.resolve(args["out-draft-md"])), { recursive: true });
      fs.writeFileSync(args["out-draft-md"], draft.markdown, "utf8");
    }

    console.log(
      JSON.stringify(
        {
          ok: true,
          kevMatches: kevDiff ? kevDiff.matchCount : null,
          osvAffected: osvResult ? osvResult.affectedPackageCount : null,
          human_review_required: draft.json.human_review_required,
          auto_filed: draft.json.auto_filed,
          notice: draft.json.notice,
        },
        null,
        2
      )
    );
    return;
  }

  usage();
  throw new Error(`Unknown command: ${cmd}`);
}

main().catch((err) => {
  console.error(`ERROR: ${err.message}`);
  process.exit(1);
});
