import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  MAX_INPUT_BYTES,
  buildOsvBatchPayload,
  diffCisaKev,
  generateEd25519Keypair,
  generateEnisaEarlyWarningDraft,
  parseInputToCycloneDx,
  parseOsvBatchResponse,
  sanitizeAppName,
  sanitizePurl,
  scrubCycloneDxDocument,
  scrubText,
  scoreCraReadiness,
  signCycloneDx,
  verifyCycloneDx,
} from "../src/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES = path.join(__dirname, "fixtures");
const CLI = path.join(__dirname, "..", "bin", "cra-attest.mjs");

function readFixture(name) {
  return fs.readFileSync(path.join(FIXTURES, name), "utf8");
}

test("parses npm package-lock.json v3 and scrubs credentials/local links", () => {
  const { format, sbom } = parseInputToCycloneDx(readFixture("package-lock.json"), {
    filename: "package-lock.json",
  });
  assert.equal(format, "package-lock");
  assert.equal(sbom.specVersion, "1.6");
  const serialized = JSON.stringify(sbom);
  assert.equal(serialized.includes("secretpass"), false);
  assert.equal(serialized.includes("leak123"), false);
  assert.equal(serialized.includes("/Users/alice.dev"), false);
  assert.equal(sbom.components.length, 3);
  const express = sbom.components.find((c) => c.name === "express");
  assert.ok(express);
  assert.equal(express.purl, "pkg:npm/express@4.21.2");
  assert.equal(express.hashes[0].alg, "SHA-512");
  assert.equal(express.licenses[0].expression, "MIT");
  const scoped = sbom.components.find((c) => c.name === "@types/node");
  assert.equal(scoped.purl, "pkg:npm/%40types/node@22.10.2");
  assert.equal(scoped.scope, "optional");
});

test("enforces npm v1 recursion depth cap <= 64", () => {
  let root = { version: "1.0.0" };
  let cur = root;
  for (let i = 0; i < 70; i += 1) {
    cur.dependencies = { [`pkg-${i}`]: { version: "1.0.0" } };
    cur = cur.dependencies[`pkg-${i}`];
  }
  const payload = JSON.stringify({ lockfileVersion: 1, dependencies: root.dependencies });
  assert.throws(() => parseInputToCycloneDx(payload, { format: "package-lock" }), /depth/i);
});

test("parses PyPI requirements.txt with trailing hashes after markers, wildcards, and strips PII/options", () => {
  const extraReq = [
    readFixture("requirements.txt"),
    'numpy==1.26.4; python_version >= "3.11" --hash=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    "django==4.2.*",
    "boto3>=1.28,<2.0",
  ].join("\n");
  const { format, sbom } = parseInputToCycloneDx(extraReq, {
    filename: "requirements.txt",
    appName: "/home/alice/my-py-app",
  });
  assert.equal(format, "requirements");
  assert.equal(sbom.metadata.component.name, "my-py-app");
  const serialized = JSON.stringify(sbom);
  assert.equal(serialized.includes("alice"), false);
  assert.equal(serialized.includes("tok123"), false);
  assert.equal(serialized.includes("private.pypi.local"), false);
  const flask = sbom.components.find((c) => c.name === "Flask");
  assert.equal(flask.purl, "pkg:pypi/flask@3.0.3");
  assert.equal(flask.hashes[0].alg, "SHA-256");
  const numpy = sbom.components.find((c) => c.name === "numpy");
  assert.equal(numpy.hashes[0].alg, "SHA-256");
  const django = sbom.components.find((c) => c.name === "django");
  assert.equal(django.version, undefined);
  assert.equal(django.properties[0].value, "UNPINNED");
  const boto3 = sbom.components.find((c) => c.name === "boto3");
  assert.equal(boto3.version, undefined);
  const reqs = sbom.components.find((c) => c.name === "requests");
  assert.equal(reqs.version, undefined);
  const urllib3 = sbom.components.find((c) => c.name === "urllib3");
  assert.equal(urllib3.purl, "pkg:pypi/urllib3@2.2.2");
});

test("parses Go go.mod stripping /v2 suffix and skipping replace blocks", () => {
  const modText = [
    "module github.com/acme-eu/telemetry-agent/v2",
    "go 1.23",
    "require (",
    "\tgithub.com/gin-gonic/gin v1.10.0",
    "\tgolang.org/x/crypto v0.28.0 // indirect",
    ")",
    "replace (",
    "\tgithub.com/acme-eu/local-lib => /Users/alice.dev/go/local-lib",
    ")",
  ].join("\n");
  const { format, sbom } = parseInputToCycloneDx(modText, { filename: "go.mod" });
  assert.equal(format, "go-mod");
  assert.equal(sbom.metadata.component.name, "telemetry-agent");
  const serialized = JSON.stringify(sbom);
  assert.equal(serialized.includes("/Users/alice.dev"), false);
  assert.equal(serialized.includes("local-lib"), false);
  assert.equal(sbom.components.length, 2);
});

test("parses Rust Cargo.lock safely against prototype keys and scrubs path+file:// sources", () => {
  const cargoText = [
    readFixture("Cargo.lock"),
    '__proto__ = "polluted"',
    'constructor = "polluted"',
  ].join("\n");
  const { format, sbom } = parseInputToCycloneDx(cargoText, {
    filename: "Cargo.lock",
    appName: "rust-gateway",
  });
  assert.equal(format, "cargo-lock");
  assert.equal(({}).polluted, undefined);
  const serialized = JSON.stringify(sbom);
  assert.equal(serialized.includes("/Users/alice.dev"), false);
  assert.equal(serialized.includes("file://"), false);
  const serde = sbom.components.find((c) => c.name === "serde");
  assert.equal(serde.purl, "pkg:cargo/serde@1.0.215");
  assert.equal(serde.hashes[0].alg, "SHA-256");
  const localCrate = sbom.components.find((c) => c.name === "local-crate");
  assert.equal(localCrate.supplier, undefined);
});

test("scrubs CycloneDX metadata, sensitive keys, purl qualifiers/subpaths, affects refs, and extended paths", () => {
  const rawCdx = JSON.parse(readFixture("sample.cdx.json"));
  rawCdx.metadata.properties.push(
    { name: "git:author", value: "Alice" },
    { name: "build:hostname", value: "ci-runner-01" },
    { name: "app:private_key", value: "dummy" },
    { name: "notes:path", value: "\\\\fileserver\\share\\build" }
  );
  rawCdx.components[0].purl = "pkg:npm/express@4.21.2?repository_url=https://user:pw@private.local#sub/path";
  rawCdx.vulnerabilities[0].affects = [
    { ref: "pkg:npm/express@4.21.2" },
    { ref: "/mnt/c/Users/alice/repo" },
  ];
  const { sbom } = parseInputToCycloneDx(JSON.stringify(rawCdx), { filename: "sample.cdx.json" });
  const serialized = JSON.stringify(sbom);
  assert.equal(serialized.includes("alice.dev@acme-internal.example"), false);
  assert.equal(serialized.includes("git:author"), false);
  assert.equal(serialized.includes("build:hostname"), false);
  assert.equal(serialized.includes("private_key"), false);
  assert.equal(serialized.includes("fileserver"), false);
  assert.equal(serialized.includes("repository_url"), false);
  assert.equal(serialized.includes("/mnt/c/Users"), false);
  assert.equal(sbom.components[0].purl, "pkg:npm/express@4.21.2");
  assert.equal(sbom.vulnerabilities[0].affects.length, 1);

  // Build OSV payload strips qualifiers/subpath and drops PII purls
  const osv = buildOsvBatchPayload({
    components: [
      { name: "express", version: "4.21.2", purl: "pkg:npm/express@4.21.2?vcs_url=https://tok@host#dir" },
      { name: "bad", version: "1.0.0", purl: "pkg:npm/alice@corp.internal@1.0.0" },
      { name: "email", version: "", purl: "pkg:npm/alice@example.com" },
    ],
  });
  assert.deepEqual(osv.queries, [{ package: { purl: "pkg:npm/express@4.21.2" } }]);

  // Unsupported JSON schemas named like requirements must fail closed instead of parsing as 0 components
  assert.throws(
    () => parseInputToCycloneDx('{"spdxVersion":"SPDX-2.3","packages":[]}', { filename: "requirements.spdx.json" }),
    /Unsupported|Unable to detect/i
  );
  assert.throws(
    () => parseInputToCycloneDx("{bad json", { filename: "requirements-sbom.json" }),
    /Unable to detect/i
  );

  // Prerelease and pseudo-version purls must be preserved cleanly
  for (const validPrerelease of [
    "pkg:pypi/foo@1.0.0.dev0",
    "pkg:pypi/foo@1.0.0.rc1",
    "pkg:pypi/foo@1.0.0.post1",
    "pkg:npm/express@5.0.0-alpha.beta",
    "pkg:golang/github.com/foo/bar@v0.0.0-20240101.abc",
    "pkg:npm/foo@v1-alpha.beta",
  ]) {
    assert.equal(sanitizePurl(validPrerelease), validPrerelease, `Should preserve ${validPrerelease}`);
  }
  assert.equal(
    sanitizePurl("pkg:npm/express@5.0.0-alpha.beta?repository_url=https://u:t@internal/"),
    "pkg:npm/express@5.0.0-alpha.beta"
  );
  assert.equal(sanitizePurl("pkg:npm/user:pass@1.0.0"), null);
  assert.equal(sanitizePurl("pkg:npm/alice@example.com"), null);
  assert.equal(sanitizePurl("pkg:npm/alice@163.com"), null);
  assert.equal(sanitizePurl("pkg:npm/alice@3m.com"), null);

  // Extended scrubText coverage
  assert.equal(scrubText("https://onlytoken@registry.example.com/pkg").includes("onlytoken"), false);
  assert.equal(scrubText("/var/log/app.log").includes("/var/log"), false);
  assert.equal(scrubText("/tmp/build/out").includes("/tmp/build"), false);
  assert.equal(scrubText("/opt/secret/bin").includes("/opt/secret"), false);
  assert.equal(scrubText("/srv/private/app").includes("/srv/private"), false);
  assert.equal(scrubText("/private/var/build").includes("/private/var"), false);
  assert.equal(scrubText("~/projects/demo").includes("~/projects"), false);
  assert.equal(scrubText("/mnt/c/Users/bob/key").includes("/mnt/c/Users"), false);
  assert.equal(scrubText("\\\\server\\share\\file").includes("\\\\server\\share"), false);
});

test("enforces 5 MB input cap and linear-time ReDoS safety (< 50 ms)", () => {
  assert.throws(
    () => parseInputToCycloneDx("x".repeat(MAX_INPUT_BYTES + 10), { format: "requirements" }),
    /maximum allowed size/i
  );

  const cases = [
    ["plain 50k", () => scrubText("a".repeat(50000))],
    ["email backtrack", () => scrubText(`${"a".repeat(40000)}@${"b.".repeat(5000)}1`)],
    ["hyphen trim", () => sanitizeAppName(`a${"-".repeat(50000)}b`)],
    ["req whitespace comment", () => parseInputToCycloneDx(`${" ".repeat(50000)}requests==2.31.0`, { format: "requirements" })],
  ];
  for (const [label, fn] of cases) {
    const t0 = performance.now();
    fn();
    const dt = performance.now() - t0;
    assert.ok(dt < 50, `${label} took ${dt.toFixed(1)} ms (>= 50 ms)`);
  }
});

test("signs and verifies DSSEv1 PAE Ed25519 locally and scores pinned (15/15) vs self-asserted (10/15)", () => {
  const { sbom } = parseInputToCycloneDx(readFixture("sample.cdx.json"));
  const { publicJwk, privateJwk } = generateEd25519Keypair({ keyId: "test-k1" });
  const signed = signCycloneDx(sbom, privateJwk);

  assert.equal("d" in signed.signature.publicKey, false);
  assert.equal(JSON.stringify(signed).includes(privateJwk.d), false);

  const okTrusted = verifyCycloneDx(signed, publicJwk);
  assert.equal(okTrusted.valid, true);
  assert.equal(okTrusted.selfAssertedKey, false);
  const pinnedReport = scoreCraReadiness(signed, { signatureStatus: okTrusted });
  assert.equal(pinnedReport.checks.find((c) => c.id === "dsse_signature").points, 15);
  assert.equal(pinnedReport.checks.find((c) => c.id === "dsse_signature").status, "pass");
  assert.equal(pinnedReport.score, 100);

  const okSelf = verifyCycloneDx(signed, null);
  assert.equal(okSelf.valid, true);
  assert.equal(okSelf.selfAssertedKey, true);
  const selfReport = scoreCraReadiness(signed, { signatureStatus: okSelf });
  assert.equal(selfReport.checks.find((c) => c.id === "dsse_signature").points, 10);
  assert.equal(selfReport.checks.find((c) => c.id === "dsse_signature").status, "warn");

  assert.throws(() => verifyCycloneDx(signed, privateJwk));

  const tampered = structuredClone(signed);
  tampered.components[0].version = "9.9.9";
  assert.equal(verifyCycloneDx(tampered, publicJwk).reason, "SIGNATURE_MISMATCH");

  const other = generateEd25519Keypair({ keyId: "other-k2" });
  assert.equal(verifyCycloneDx(signed, other.publicJwk).reason, "KEY_MISMATCH");
});

test("diffs CISA KEV avoiding generic stopwords and generates ENISA 24h draft with EUVD attribution", () => {
  const { sbom } = parseInputToCycloneDx(readFixture("sample.cdx.json"));
  const kevCatalog = JSON.parse(readFixture("kev_sample.json"));
  kevCatalog.vulnerabilities.push({
    cveID: "CVE-2026-77777",
    vendorProject: "GenericVendor",
    product: "Server",
    vulnerabilityName: "Stopword Test Entry",
    dateAdded: "2026-12-27",
    requiredAction: "Patch server.",
  });

  const npmWithDevServer = {
    components: [{ name: "webpack-dev-server", version: "5.0.0", purl: "pkg:npm/webpack-dev-server@5.0.0" }],
  };
  const stopwordDiff = diffCisaKev(npmWithDevServer, kevCatalog, { nowIso: "2026-12-27T12:00:00Z" });
  assert.equal(stopwordDiff.matchCount, 0);

  const kevDiff = diffCisaKev(sbom, kevCatalog, { windowHours: 24, nowIso: "2026-12-27T12:00:00Z" });
  assert.equal(kevDiff.matchCount, 1);
  assert.equal(kevDiff.matches[0].cveID, "CVE-2026-99999");

  const { indexMap } = buildOsvBatchPayload(sbom);
  const osvResult = parseOsvBatchResponse(indexMap, {
    results: [{ vulns: [{ id: "GHSA-test-0001", modified: "2026-12-26T00:00:00Z" }] }],
  });
  const draft = generateEnisaEarlyWarningDraft({ sbom, kevDiff, osvResult });
  assert.equal(draft.json.human_review_required, true);
  assert.equal(draft.json.auto_filed, false);
  assert.equal(
    draft.json.notice,
    "Secondary best-effort feed diff alert - verify and file manually via ENISA SRP (EU Login)"
  );
  assert.ok(draft.json.feed_attributions.enisaEuvd.includes("ENISA"));
  assert.equal(draft.json.notice.includes("\u2014"), false);
  assert.equal(draft.markdown.includes("\u2014"), false);
});

test("CLI S-1 regression: generate -> sign -> score yields 15/15 pinned and 10/15 self-asserted for all 4 lockfiles", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "cra-attest-s1-"));
  try {
    const keyDir = path.join(tmp, "keys");
    execFileSync(process.execPath, [CLI, "keygen", "--out-dir", keyDir, "--key-id", "ci-k1"]);
    const privPath = path.join(keyDir, "private.jwk.json");
    const pubPath = path.join(keyDir, "public.jwk.json");

    for (const fixture of ["package-lock.json", "requirements.txt", "go.mod", "Cargo.lock"]) {
      const sbomPath = path.join(tmp, `${fixture}.cdx.json`);
      const signedPath = path.join(tmp, `${fixture}.signed.cdx.json`);
      const pinnedReportPath = path.join(tmp, `${fixture}.pinned.report.json`);
      const selfReportPath = path.join(tmp, `${fixture}.self.report.json`);

      execFileSync(process.execPath, [
        CLI, "generate", "--input", path.join(FIXTURES, fixture), "--out", sbomPath,
      ]);
      execFileSync(process.execPath, [
        CLI, "sign", "--input", sbomPath, "--key", privPath, "--out", signedPath,
      ]);
      const verifyOut = execFileSync(process.execPath, [
        CLI, "verify", "--input", signedPath, "--pub-key", pubPath,
      ], { encoding: "utf8" });
      assert.equal(JSON.parse(verifyOut).valid, true, `${fixture}: verify failed`);

      execFileSync(process.execPath, [
        CLI, "score", "--input", signedPath, "--pub-key", pubPath, "--out", pinnedReportPath,
      ]);
      const pinnedRep = JSON.parse(fs.readFileSync(pinnedReportPath, "utf8"));
      assert.ok(pinnedRep.summary.componentCount > 0, `${fixture}: expected componentCount > 0, got 0`);
      const pinnedSigCheck = pinnedRep.checks.find((c) => c.id === "dsse_signature");
      assert.equal(pinnedSigCheck.points, 15, `${fixture}: expected 15/15 pinned, got ${pinnedSigCheck.points} (${pinnedSigCheck.detail})`);
      assert.equal(pinnedSigCheck.status, "pass", `${fixture}: expected pass pinned`);

      // Verify byte-exact preservation and signature validity after scrubCycloneDxDocument()
      const rawUnsigned = JSON.parse(fs.readFileSync(sbomPath, "utf8"));
      const rawSigned = JSON.parse(fs.readFileSync(signedPath, "utf8"));
      const scrubbedSigned = scrubCycloneDxDocument(rawSigned);
      const { signature: _sig, ...unsignedScrubbed } = scrubbedSigned;
      void _sig;
      assert.equal(
        JSON.stringify(unsignedScrubbed),
        JSON.stringify(rawUnsigned),
        `${fixture}: scrubCycloneDxDocument mutated unsigned JSON payload`
      );
      const pubJwk = JSON.parse(fs.readFileSync(pubPath, "utf8"));
      assert.equal(
        verifyCycloneDx(scrubbedSigned, pubJwk).valid,
        true,
        `${fixture}: signature invalid after scrubCycloneDxDocument`
      );

      execFileSync(process.execPath, [
        CLI, "score", "--input", signedPath, "--out", selfReportPath,
      ]);
      const selfRep = JSON.parse(fs.readFileSync(selfReportPath, "utf8"));
      const selfSigCheck = selfRep.checks.find((c) => c.id === "dsse_signature");
      assert.equal(selfSigCheck.points, 10, `${fixture}: expected 10/15 self-asserted, got ${selfSigCheck.points}`);
      assert.equal(selfSigCheck.status, "warn", `${fixture}: expected warn self-asserted`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
