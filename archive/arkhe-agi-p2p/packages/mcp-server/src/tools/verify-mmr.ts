import * as path from "path";

export interface WasmMmrVerifier {
  compute_mmr_root_json(leavesHexJson: string): string;
  mmr_root_and_proof_json(leavesHexJson: string, targetIndex: number): string;
  mmr_consistency_proof_json(leavesHexJson: string, oldSize: number): string;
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

export const PROFILE_ID = "AKG-MMR-v2";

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

function normalizeDigest32Array(value: unknown): string[] | null {
  if (!Array.isArray(value)) {
    return null;
  }
  const normalized: string[] = [];
  for (const item of value) {
    const hex = normalizeDigest32Hex(item);
    if (!hex) {
      return null;
    }
    normalized.push(hex);
  }
  return normalized;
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

    // Exige perfil explícito AKG-MMR-v2 para rejeitar provas AKG-MMR-v1 ou sem versão.
    if (proof.profile !== PROFILE_ID) {
      return { valid: false };
    }

    if (
      checkpoint.profile !== undefined &&
      checkpoint.profile !== PROFILE_ID
    ) {
      return { valid: false };
    }

    const expectedRootHex = normalizeDigest32Hex(checkpoint.bagged_peak_hash);
    if (!expectedRootHex) {
      return { valid: false };
    }

    // Se a prova carregar bagged_peak_hash, deve coincidir com a raiz do checkpoint selado.
    if (proof.bagged_peak_hash !== undefined) {
      const proofRootHex = normalizeDigest32Hex(proof.bagged_peak_hash);
      if (!proofRootHex || proofRootHex !== expectedRootHex) {
        return { valid: false };
      }
    }

    // Se o checkpoint carregar total_leaves, deve coincidir com total_leaves da prova.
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

    // Se o bundle e proof.leaf forem informados, ambos devem concordar.
    if (proof.leaf !== undefined) {
      const proofLeafHex = normalizeDigest32Hex(proof.leaf);
      if (!proofLeafHex || proofLeafHex !== leafHex) {
        return { valid: false };
      }
    }

    const wasm = loadWasmVerifier();
    const isValid = wasm.verify_inclusion_proof_json(
      leafHex,
      JSON.stringify(proof),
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

export async function verifyMmrConsistencyTool(
  bundleJson: string
): Promise<{ valid: boolean; oldRoot?: string; newRoot?: string }> {
  try {
    const parsed = JSON.parse(bundleJson);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { valid: false };
    }

    const raw = parsed as Record<string, unknown>;
    let proofSource: Record<string, unknown>;
    if (raw.consistency_proof !== undefined) {
      if (
        !raw.consistency_proof ||
        typeof raw.consistency_proof !== "object" ||
        Array.isArray(raw.consistency_proof)
      ) {
        return { valid: false };
      }
      proofSource = raw.consistency_proof as Record<string, unknown>;
    } else if (raw.mmr_consistency_proof !== undefined) {
      if (
        !raw.mmr_consistency_proof ||
        typeof raw.mmr_consistency_proof !== "object" ||
        Array.isArray(raw.mmr_consistency_proof)
      ) {
        return { valid: false };
      }
      proofSource = raw.mmr_consistency_proof as Record<string, unknown>;
    } else {
      proofSource = raw;
    }

    let oldCheckpoint: Record<string, unknown> | null = null;
    if (raw.old_checkpoint !== undefined) {
      if (
        !raw.old_checkpoint ||
        typeof raw.old_checkpoint !== "object" ||
        Array.isArray(raw.old_checkpoint)
      ) {
        return { valid: false };
      }
      oldCheckpoint = raw.old_checkpoint as Record<string, unknown>;
    }

    let newCheckpoint: Record<string, unknown> | null = null;
    if (raw.new_checkpoint !== undefined) {
      if (
        !raw.new_checkpoint ||
        typeof raw.new_checkpoint !== "object" ||
        Array.isArray(raw.new_checkpoint)
      ) {
        return { valid: false };
      }
      newCheckpoint = raw.new_checkpoint as Record<string, unknown>;
    }

    // Exige perfil explícito AKG-MMR-v2 para rejeitar provas AKG-MMR-v1 ou sem versão.
    if (proofSource.profile !== PROFILE_ID) {
      return { valid: false };
    }
    if (
      oldCheckpoint?.profile !== undefined &&
      oldCheckpoint.profile !== PROFILE_ID
    ) {
      return { valid: false };
    }
    if (
      newCheckpoint?.profile !== undefined &&
      newCheckpoint.profile !== PROFILE_ID
    ) {
      return { valid: false };
    }

    if (
      typeof proofSource.old_size !== "number" ||
      !Number.isSafeInteger(proofSource.old_size) ||
      proofSource.old_size < 0 ||
      typeof proofSource.new_size !== "number" ||
      !Number.isSafeInteger(proofSource.new_size) ||
      proofSource.new_size < 0
    ) {
      return { valid: false };
    }

    if (
      oldCheckpoint?.total_leaves !== undefined &&
      oldCheckpoint.total_leaves !== proofSource.old_size
    ) {
      return { valid: false };
    }
    if (
      newCheckpoint?.total_leaves !== undefined &&
      newCheckpoint.total_leaves !== proofSource.new_size
    ) {
      return { valid: false };
    }

    const oldRootFromCheckpoint = oldCheckpoint
      ? normalizeDigest32Hex(oldCheckpoint.bagged_peak_hash)
      : null;
    if (oldCheckpoint && !oldRootFromCheckpoint) {
      return { valid: false };
    }
    const oldRootFromProof =
      normalizeDigest32Hex(proofSource.old_root_hex) ??
      normalizeDigest32Hex(proofSource.old_root);
    const oldRootFromBundle =
      normalizeDigest32Hex(raw.old_root_hex) ??
      normalizeDigest32Hex(raw.old_root);

    if (
      oldRootFromCheckpoint &&
      oldRootFromProof &&
      oldRootFromCheckpoint !== oldRootFromProof
    ) {
      return { valid: false };
    }
    if (
      oldRootFromCheckpoint &&
      oldRootFromBundle &&
      oldRootFromCheckpoint !== oldRootFromBundle
    ) {
      return { valid: false };
    }
    const oldRootHex =
      oldRootFromCheckpoint ?? oldRootFromBundle ?? oldRootFromProof;
    if (!oldRootHex) {
      return { valid: false };
    }

    const newRootFromCheckpoint = newCheckpoint
      ? normalizeDigest32Hex(newCheckpoint.bagged_peak_hash)
      : null;
    if (newCheckpoint && !newRootFromCheckpoint) {
      return { valid: false };
    }
    const newRootFromProof =
      normalizeDigest32Hex(proofSource.new_root_hex) ??
      normalizeDigest32Hex(proofSource.new_root);
    const newRootFromBundle =
      normalizeDigest32Hex(raw.new_root_hex) ??
      normalizeDigest32Hex(raw.new_root);

    if (
      newRootFromCheckpoint &&
      newRootFromProof &&
      newRootFromCheckpoint !== newRootFromProof
    ) {
      return { valid: false };
    }
    if (
      newRootFromCheckpoint &&
      newRootFromBundle &&
      newRootFromCheckpoint !== newRootFromBundle
    ) {
      return { valid: false };
    }
    const newRootHex =
      newRootFromCheckpoint ?? newRootFromBundle ?? newRootFromProof;
    if (!newRootHex) {
      return { valid: false };
    }

    const oldPeaks = normalizeDigest32Array(proofSource.old_peaks);
    const rightSiblings = normalizeDigest32Array(proofSource.right_siblings);
    const newPeaks = normalizeDigest32Array(proofSource.new_peaks);
    if (!oldPeaks || !rightSiblings || !newPeaks) {
      return { valid: false };
    }

    const normalizedProof = {
      profile: PROFILE_ID,
      old_size: proofSource.old_size,
      new_size: proofSource.new_size,
      old_peaks: oldPeaks,
      right_siblings: rightSiblings,
      new_peaks: newPeaks,
    };

    const wasm = loadWasmVerifier();
    const isValid = wasm.verify_consistency_proof_json(
      oldRootHex,
      newRootHex,
      JSON.stringify(normalizedProof)
    );

    if (!isValid) {
      return { valid: false };
    }

    return { valid: true, oldRoot: oldRootHex, newRoot: newRootHex };
  } catch {
    return { valid: false };
  }
}
