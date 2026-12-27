// Client-side only DSSEv1 PAE Ed25519 key generation, signing, and verification.
// Uses Node.js built-in crypto exclusively (zero external dependencies, zero key upload).

import crypto from "node:crypto";

export const CYCLONEDX_PAYLOAD_TYPE = "application/vnd.cyclonedx+json";

export function computeDssePAE(payloadType, payload) {
  const typeBuf = Buffer.from(payloadType, "utf8");
  const payloadBuf = Buffer.isBuffer(payload)
    ? payload
    : Buffer.from(typeof payload === "string" ? payload : JSON.stringify(payload), "utf8");
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${typeBuf.length} `, "utf8"),
    typeBuf,
    Buffer.from(` ${payloadBuf.length} `, "utf8"),
    payloadBuf,
  ]);
}

export function getSbomPAE(sbom) {
  const { signature, ...unsignedSbom } = sbom;
  void signature;
  return computeDssePAE(CYCLONEDX_PAYLOAD_TYPE, JSON.stringify(unsignedSbom));
}

export function generateEd25519Keypair({ keyId = "cra-attest-ed25519-k1" } = {}) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const pubRaw = publicKey.export({ format: "jwk" });
  const privRaw = privateKey.export({ format: "jwk" });
  const publicJwk = {
    kty: pubRaw.kty,
    crv: pubRaw.crv,
    x: pubRaw.x,
    kid: keyId,
    use: "sig",
  };
  const privateJwk = {
    kty: privRaw.kty,
    crv: privRaw.crv,
    x: privRaw.x,
    d: privRaw.d,
    kid: keyId,
    use: "sig",
  };
  return { publicJwk, privateJwk };
}

function validatePrivateJwk(jwk) {
  if (
    !jwk ||
    typeof jwk !== "object" ||
    jwk.kty !== "OKP" ||
    jwk.crv !== "Ed25519" ||
    typeof jwk.d !== "string" ||
    jwk.d.length < 32 ||
    typeof jwk.x !== "string" ||
    jwk.x.length < 32
  ) {
    throw new Error("Invalid Ed25519 private JWK (requires kty='OKP', crv='Ed25519', x, and d).");
  }
  return jwk;
}

function validatePublicJwk(jwk) {
  if (
    !jwk ||
    typeof jwk !== "object" ||
    jwk.kty !== "OKP" ||
    jwk.crv !== "Ed25519" ||
    typeof jwk.x !== "string" ||
    jwk.x.length < 32
  ) {
    throw new Error("Invalid Ed25519 public JWK (requires kty='OKP', crv='Ed25519', and x).");
  }
  if ("d" in jwk) {
    throw new Error("Refusing to accept private key material ('d') where a public JWK is required.");
  }
  return jwk;
}

export function signCycloneDx(sbom, privateJwk, keyIdOverride = "") {
  if (!sbom || typeof sbom !== "object" || sbom.bomFormat !== "CycloneDX") {
    throw new Error("Cannot sign non-CycloneDX document.");
  }
  const priv = validatePrivateJwk(privateJwk);
  const { signature: _ignored, ...unsignedSbom } = sbom;
  void _ignored;

  // Guard: guarantee zero private key material is serialized into the SBOM
  const serialized = JSON.stringify(unsignedSbom);
  if (/"d"\s*:/.test(serialized) && serialized.includes(priv.d)) {
    throw new Error("Refusing to sign SBOM containing private key material.");
  }

  const pae = computeDssePAE(CYCLONEDX_PAYLOAD_TYPE, serialized);
  const privKey = crypto.createPrivateKey({ key: priv, format: "jwk" });
  const sigValue = crypto.sign(null, pae, privKey).toString("base64");
  const keyId = keyIdOverride || priv.kid || "cra-attest-ed25519-k1";

  return {
    ...unsignedSbom,
    signature: {
      algorithm: "Ed25519",
      keyId,
      envelope: "DSSEv1-PAE",
      publicKey: {
        kty: "OKP",
        crv: "Ed25519",
        x: priv.x,
      },
      value: sigValue,
    },
  };
}

export function verifyCycloneDx(signedSbom, trustedPublicJwk = null) {
  if (!signedSbom || typeof signedSbom !== "object") {
    return { valid: false, reason: "INVALID_DOCUMENT", selfAssertedKey: false };
  }
  const sig = signedSbom.signature;
  if (!sig || typeof sig !== "object") {
    return { valid: false, reason: "MISSING_SIGNATURE", selfAssertedKey: false };
  }
  if (sig.algorithm !== "Ed25519" || typeof sig.value !== "string" || !sig.value.trim()) {
    return { valid: false, reason: "UNSUPPORTED_OR_EMPTY_SIGNATURE", selfAssertedKey: false };
  }

  let verifyJwk;
  let selfAssertedKey = false;
  if (trustedPublicJwk) {
    verifyJwk = validatePublicJwk(trustedPublicJwk);
    if (sig.publicKey?.x && sig.publicKey.x !== verifyJwk.x) {
      return { valid: false, reason: "KEY_MISMATCH", selfAssertedKey: false };
    }
  } else {
    if (!sig.publicKey || typeof sig.publicKey !== "object") {
      return { valid: false, reason: "MISSING_PUBLIC_KEY", selfAssertedKey: false };
    }
    try {
      verifyJwk = validatePublicJwk(sig.publicKey);
    } catch {
      return { valid: false, reason: "INVALID_EMBEDDED_PUBLIC_KEY", selfAssertedKey: false };
    }
    selfAssertedKey = true;
  }

  try {
    const pubKey = crypto.createPublicKey({ key: verifyJwk, format: "jwk" });
    const pae = getSbomPAE(signedSbom);
    const sigBuf = Buffer.from(sig.value, "base64");
    const ok = crypto.verify(null, pae, pubKey, sigBuf);
    return {
      valid: ok,
      reason: ok ? "VALID_SIGNATURE" : "SIGNATURE_MISMATCH",
      keyId: sig.keyId || null,
      selfAssertedKey,
    };
  } catch (err) {
    return {
      valid: false,
      reason: `VERIFICATION_ERROR: ${err.message}`,
      selfAssertedKey,
    };
  }
}
