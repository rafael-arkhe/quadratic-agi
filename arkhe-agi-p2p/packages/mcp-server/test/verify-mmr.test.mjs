import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const require = createRequire(import.meta.url);

const { verifyMmrTool } = require("../dist/tools/verify-mmr.js");
const wasm = require("../wasm/arkhe_mmr.js");

const goldenVectorsPath = path.resolve(
  __dirname,
  "../../../../tests/golden_vectors.json"
);
const goldenVectors = JSON.parse(fs.readFileSync(goldenVectorsPath, "utf8"));
const mmrVectors = goldenVectors.vectors.filter(
  (v) => v.component === "WormGraph MMR"
);

function hexToBytes(hex) {
  const bytes = [];
  for (let i = 0; i < hex.length; i += 2) {
    bytes.push(parseInt(hex.slice(i, i + 2), 16));
  }
  return bytes;
}

function flipFirstByteHex(hex) {
  const firstByte = (parseInt(hex.slice(0, 2), 16) ^ 0xff)
    .toString(16)
    .padStart(2, "0");
  return firstByte + hex.slice(2);
}

test("WASM verifier passes all 7 golden MMR vectors (MMR-001 through MMR-008)", async () => {
  assert.equal(mmrVectors.length, 7);

  for (const v of mmrVectors) {
    const leaves = v.input.leaves;
    const targetIndex = v.input.target_index;
    const expectedRoot = v.expected_output.root_hash_hex;
    const expectedHashes = v.expected_output.inclusion_proof_hashes;
    const expectedDirs = v.expected_output.inclusion_proof_directions;

    // 1. Direct WASM root & proof generation matches golden vector
    const generated = JSON.parse(
      wasm.mmr_root_and_proof_json(JSON.stringify(leaves), targetIndex)
    );
    assert.equal(generated.profile, "AKG-MMR-v2", `${v.id} profile`);
    assert.equal(generated.root_hash_hex, expectedRoot, `${v.id} root`);
    assert.deepEqual(
      generated.inclusion_proof_hashes,
      expectedHashes,
      `${v.id} hashes`
    );
    assert.deepEqual(
      generated.inclusion_proof_directions,
      expectedDirs,
      `${v.id} directions`
    );

    // 2. verifyMmrTool accepts valid hex-encoded bundle
    const hexBundle = {
      mmr_proof: {
        profile: "AKG-MMR-v2",
        leaf: leaves[targetIndex],
        leaf_index: targetIndex,
        total_leaves: leaves.length,
        bagged_peak_hash: expectedRoot,
        siblings: expectedHashes,
        directions: expectedDirs,
      },
      sealed_checkpoint: {
        total_leaves: leaves.length,
        bagged_peak_hash: expectedRoot,
      },
    };
    const hexResult = await verifyMmrTool(JSON.stringify(hexBundle));
    assert.deepEqual(hexResult, { valid: true, baggedPeak: expectedRoot });

    // 3. verifyMmrTool accepts Rust serde Digest32 byte-array-encoded bundle
    const rustBundle = {
      mmr_proof: {
        profile: "AKG-MMR-v2",
        leaf: hexToBytes(leaves[targetIndex]),
        leaf_index: targetIndex,
        total_leaves: leaves.length,
        bagged_peak_hash: hexToBytes(expectedRoot),
        siblings: expectedHashes.map(hexToBytes),
        directions: expectedDirs,
      },
      sealed_checkpoint: {
        total_leaves: leaves.length,
        bagged_peak_hash: hexToBytes(expectedRoot),
      },
    };
    const rustResult = await verifyMmrTool(JSON.stringify(rustBundle));
    assert.deepEqual(rustResult, { valid: true, baggedPeak: expectedRoot });
  }
});

test("verifyMmrTool rejects tampered leaf, tampered sibling, tampered root, and legacy O(N) proofs", async () => {
  const v = mmrVectors.find((x) => x.id === "MMR-007");
  const leaves = v.input.leaves;
  const targetIndex = v.input.target_index;
  const expectedRoot = v.expected_output.root_hash_hex;
  const expectedHashes = v.expected_output.inclusion_proof_hashes;
  const expectedDirs = v.expected_output.inclusion_proof_directions;

  const makeBundle = () => ({
    mmr_proof: {
      profile: "AKG-MMR-v2",
      leaf: leaves[targetIndex],
      leaf_index: targetIndex,
      total_leaves: leaves.length,
      bagged_peak_hash: expectedRoot,
      siblings: [...expectedHashes],
      directions: [...expectedDirs],
    },
    sealed_checkpoint: {
      total_leaves: leaves.length,
      bagged_peak_hash: expectedRoot,
    },
  });

  // Tampered leaf
  const badLeaf = makeBundle();
  badLeaf.mmr_proof.leaf = flipFirstByteHex(badLeaf.mmr_proof.leaf);
  assert.deepEqual(await verifyMmrTool(JSON.stringify(badLeaf)), {
    valid: false,
  });

  // Tampered sibling
  const badSibling = makeBundle();
  badSibling.mmr_proof.siblings[0] = flipFirstByteHex(
    badSibling.mmr_proof.siblings[0]
  );
  assert.deepEqual(await verifyMmrTool(JSON.stringify(badSibling)), {
    valid: false,
  });

  // Tampered checkpoint root
  const badRoot = makeBundle();
  badRoot.sealed_checkpoint.bagged_peak_hash = flipFirstByteHex(expectedRoot);
  badRoot.mmr_proof.bagged_peak_hash =
    badRoot.sealed_checkpoint.bagged_peak_hash;
  assert.deepEqual(await verifyMmrTool(JSON.stringify(badRoot)), {
    valid: false,
  });

  // Legacy unversioned O(N) proof without profile/directions
  const legacyProof = {
    mmr_proof: {
      leaf_index: 0,
      total_leaves: 2,
      bagged_peak_hash: expectedRoot,
      siblings: [leaves[1]],
    },
    sealed_checkpoint: {
      bagged_peak_hash: expectedRoot,
    },
  };
  assert.deepEqual(await verifyMmrTool(JSON.stringify(legacyProof)), {
    valid: false,
  });
});

test("verifyMmrTool and WASM verifier reject superseded AKG-MMR-v1 proof (MMR-NEG-004)", async () => {
  const negVector = goldenVectors.vectors.find((v) => v.id === "MMR-NEG-004");
  assert.ok(negVector, "MMR-NEG-004 golden vector must exist");
  assert.equal(negVector.expected_output.valid, false);

  const {
    profile,
    leaf_hex,
    leaf_index,
    total_leaves,
    hashes,
    directions,
    expected_root_hex,
  } = negVector.input;

  assert.equal(profile, "AKG-MMR-v1");

  const rawProofJson = JSON.stringify({
    profile,
    leaf_index,
    total_leaves,
    hashes,
    directions,
  });
  assert.equal(
    wasm.verify_inclusion_proof_json(leaf_hex, rawProofJson, expected_root_hex),
    false,
    "WASM verifier must reject MMR-NEG-004 (AKG-MMR-v1)"
  );

  const v1Bundle = {
    mmr_proof: {
      profile,
      leaf: leaf_hex,
      leaf_index,
      total_leaves,
      bagged_peak_hash: expected_root_hex,
      siblings: hashes,
      directions,
    },
    sealed_checkpoint: {
      total_leaves,
      bagged_peak_hash: expected_root_hex,
    },
  };
  assert.deepEqual(
    await verifyMmrTool(JSON.stringify(v1Bundle)),
    { valid: false },
    "verifyMmrTool must reject MMR-NEG-004 (AKG-MMR-v1)"
  );
});
