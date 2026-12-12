import * as path from "path";

interface WasmMmrVerifier {
  verify_inclusion_proof_json(
    leafHex: string,
    proofJson: string,
    expectedRootHex: string
  ): boolean;
  verify_consistency_proof_json(
    oldRootHex: string,
    newRootHex: string,
    proofJson: string
  ): boolean;
}

const PROFILE_ID = "AKG-MMR-v2";

let cachedWasm: WasmMmrVerifier | null = null;

function loadWasmVerifier(): WasmMmrVerifier {
  if (!cachedWasm) {
    // Works both from src/tools/ (ts-node/tsx) and dist/tools/ (compiled tsc)
    const candidates = [
      path.resolve(__dirname, "../../wasm/arkhe_mmr.js"),
      path.resolve(__dirname, "../../../wasm/arkhe_mmr.js"),
    ];
    let loaded: WasmMmrVerifier | null = null;
    for (const candidate of candidates) {
      try {
        // eslint-disable-next-line @typescript-eslint/no-var-requires
        loaded = require(candidate) as WasmMmrVerifier;
        break;
      } catch {
        // try next candidate
      }
    }
    if (!loaded) {
      throw new Error("Failed to load arkhe_mmr WASM verifier module");
    }
    cachedWasm = loaded;
  }
  return cachedWasm;
}

function isLegacyV1Enabled(): boolean {
  const raw = process.env[ALLOW_LEGACY_MMR_V1_ENV];
  if (!raw) {
    return false;
  }
  const normalized = raw.trim().toLowerCase();
  return normalized === "1" || normalized === "true";
}

function emitLegacyDeprecationWarning(proof: Record<string, unknown>): void {
  const warning: LegacyDeprecationWarning = {
    event: "mmr_legacy_profile_used",
    level: "warn",
    profile: LEGACY_PROFILE_V1,
    target_profile: PROFILE_V2,
    removal_date: LEGACY_MMR_V1_REMOVAL_DATE,
    env_flag: ALLOW_LEGACY_MMR_V1_ENV,
    leaf_index: proof.leaf_index,
    total_leaves: proof.total_leaves,
    message: `Deprecated read-only ${LEGACY_PROFILE_V1} verification used; migrate to ${PROFILE_V2} before ${LEGACY_MMR_V1_REMOVAL_DATE}.`,
  };
  console.warn(JSON.stringify(warning));
}

function normalizeDigest32Hex(value: unknown): string | null {
  if (typeof value === "string") {
    if (/^[0-9a-fA-F]{64}$/.test(value)) {
      return value.toLowerCase();
    }
    return null;
  }
  if (Array.isArray(value) && value.length === 32) {
    let hex = "";
    for (const byte of value) {
      if (
        typeof byte !== "number" ||
        !Number.isInteger(byte) ||
        byte < 0 ||
        byte > 255
      ) {
        return null;
      }
      hex += byte.toString(16).padStart(2, "0");
    }
    return hex;
  }
  return null;
}

export async function verifyMmrTool(
  bundleJson: string
): Promise<{ valid: boolean; baggedPeak?: string }> {
  try {
    const parsed = JSON.parse(bundleJson);
    if (
      !parsed ||
      typeof parsed !== "object" ||
      !parsed.mmr_proof ||
      typeof parsed.mmr_proof !== "object" ||
      !parsed.sealed_checkpoint ||
      typeof parsed.sealed_checkpoint !== "object"
    ) {
      return { valid: false };
    }

    const proof = parsed.mmr_proof as Record<string, unknown>;
    const checkpoint = parsed.sealed_checkpoint as Record<string, unknown>;

    // Require explicit AKG-MMR-v2 profile versioning so legacy AKG-MMR-v1 or unversioned proofs are rejected cleanly.
    if (proof.profile !== PROFILE_ID) {
      return { valid: false };
    }

    const expectedRootHex = normalizeDigest32Hex(checkpoint.bagged_peak_hash);
    if (!expectedRootHex) {
      return { valid: false };
    }

    // If the proof carries bagged_peak_hash, it must match the sealed checkpoint root.
    if (proof.bagged_peak_hash !== undefined) {
      const proofRootHex = normalizeDigest32Hex(proof.bagged_peak_hash);
      if (!proofRootHex || proofRootHex !== expectedRootHex) {
        return { valid: false };
      }
    }

    // If the checkpoint carries total_leaves, it must match the proof's total_leaves.
    if (
      checkpoint.total_leaves !== undefined &&
      checkpoint.total_leaves !== proof.total_leaves
    ) {
      return { valid: false };
    }

    const leafHex =
      normalizeDigest32Hex(parsed.leaf) ??
      normalizeDigest32Hex(parsed.leaf_hash) ??
      normalizeDigest32Hex(proof.leaf) ??
      normalizeDigest32Hex(proof.leaf_hash);
    if (!leafHex) {
      return { valid: false };
    }

    // If both bundle-level leaf and proof.leaf are provided, they must agree.
    if (proof.leaf !== undefined) {
      const proofLeafHex = normalizeDigest32Hex(proof.leaf);
      if (!proofLeafHex || proofLeafHex !== leafHex) {
        return { valid: false };
      }
    }

    const wasm = loadWasmVerifier();
    const isValid = wasm.verify_inclusion_proof_json(
      leafHex,
      JSON.stringify(proofForWasm),
      expectedRootHex
    );

    if (!isValid) {
      return { valid: false };
    }

    return { valid: true, baggedPeak: expectedRootHex };
  } catch {
    return { valid: false };
  }
}
