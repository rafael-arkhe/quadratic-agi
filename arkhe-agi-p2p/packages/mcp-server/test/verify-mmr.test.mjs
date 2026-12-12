import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const require = createRequire(import.meta.url);

const {
  verifyMmrTool,
  PROFILE_V2,
  LEGACY_PROFILE_V1,
  ALLOW_LEGACY_MMR_V1_ENV,
  LEGACY_MMR_V1_REMOVAL_DATE,
} = require("../dist/tools/verify-mmr.js");
const wasm = require("../wasm/arkhe_mmr.js");

const goldenVectorsPath = path.resolve(
  __dirname,
  "../../../../tests/golden_vectors.json"
);
const goldenVectors = JSON.parse(fs.readFileSync(goldenVectorsPath, "utf8"));
const emptyMmrVector = goldenVectors.vectors.find(
  (v) => v.component === "WormGraph MMR Empty"
);
const mmrVectors = goldenVectors.vectors.filter(
  (v) => v.component === "WormGraph MMR"
);
const consistencyVectors = goldenVectors.vectors.filter(
  (v) => v.component === "WormGraph MMR Consistency"
);
const negativeVectors = goldenVectors.vectors.filter(
  (v) => v.component === "WormGraph MMR Negative"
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

test("WASM verifier passes empty tree vector (MMR-000) and all AKG-MMR-v2 golden vectors (MMR-001 through MMR-008)", async () => {
  assert.ok(emptyMmrVector, "MMR-000 vector must be present");
  assert.equal(
    wasm.compute_mmr_root_json(JSON.stringify(emptyMmrVector.input.leaves)),
    emptyMmrVector.expected_output.root_hash_hex,
    "MMR-000 empty root"
  );

  assert.ok(mmrVectors.length >= 6, "expected MMR-001 through MMR-007+");

  for (const v of mmrVectors) {
    const leaves = v.input.leaves;
    const targetIndex = v.input.target_index;
    const expectedRoot = v.expected_output.root_hash_hex;
    const expectedHashes = v.expected_output.inclusion_proof_hashes;
    const expectedDirs = v.expected_output.inclusion_proof_directions;

    // 1. Direct WASM root & proof generation matches golden vector under AKG-MMR-v2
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

    // 2. verifyMmrTool accepts valid hex-encoded AKG-MMR-v2 bundle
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
        profile: PROFILE_V2,
        total_leaves: leaves.length,
        bagged_peak_hash: expectedRoot,
      },
    };
    const hexResult = await verifyMmrTool(JSON.stringify(hexBundle));
    assert.deepEqual(hexResult, { valid: true, baggedPeak: expectedRoot });

    // 3. verifyMmrTool accepts Rust serde Digest32 byte-array-encoded AKG-MMR-v2 bundle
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

  // 4. Consistency proof golden vectors
  assert.ok(consistencyVectors.length >= 5);
  for (const cv of consistencyVectors) {
    const generated = JSON.parse(
      wasm.mmr_consistency_proof_json(
        JSON.stringify(cv.input.leaves),
        cv.input.old_size
      )
    );
    assert.equal(generated.profile, PROFILE_V2, `${cv.id} profile`);
    assert.equal(
      generated.old_root_hex,
      cv.expected_output.old_root_hex,
      `${cv.id} old_root`
    );
    assert.equal(
      generated.new_root_hex,
      cv.expected_output.new_root_hex,
      `${cv.id} new_root`
    );
    assert.deepEqual(
      generated.old_peaks,
      cv.expected_output.old_peaks,
      `${cv.id} old_peaks`
    );
    assert.deepEqual(
      generated.right_siblings,
      cv.expected_output.right_siblings,
      `${cv.id} right_siblings`
    );
    assert.deepEqual(
      generated.new_peaks,
      cv.expected_output.new_peaks,
      `${cv.id} new_peaks`
    );
    assert.equal(
      wasm.verify_consistency_proof_json(
        cv.expected_output.old_root_hex,
        cv.expected_output.new_root_hex,
        JSON.stringify(generated)
      ),
      true,
      `${cv.id} verify`
    );
  }
});

test("WASM verifier passes all AKG-MMR-v2 consistency golden vectors", () => {
  assert.ok(consistencyVectors.length > 0, "expected consistency golden vectors");

  for (const v of consistencyVectors) {
    const generated = JSON.parse(
      wasm.mmr_consistency_proof_json(
        JSON.stringify(v.input.leaves),
        v.input.old_size
      )
    );
    assert.equal(generated.profile, "AKG-MMR-v2", `${v.id} profile`);
    assert.equal(
      generated.old_root_hex,
      v.expected_output.old_root_hex,
      `${v.id} old_root`
    );
    assert.equal(
      generated.new_root_hex,
      v.expected_output.new_root_hex,
      `${v.id} new_root`
    );
    assert.deepEqual(
      generated.old_peaks,
      v.expected_output.old_peaks,
      `${v.id} old_peaks`
    );
    assert.deepEqual(
      generated.right_siblings,
      v.expected_output.right_siblings,
      `${v.id} right_siblings`
    );
    assert.deepEqual(
      generated.new_peaks,
      v.expected_output.new_peaks,
      `${v.id} new_peaks`
    );
    assert.equal(
      wasm.verify_consistency_proof_json(
        v.expected_output.old_root_hex,
        v.expected_output.new_root_hex,
        JSON.stringify(generated)
      ),
      true,
      `${v.id} verify_consistency_proof_json`
    );
  }
});

test("verifyMmrTool and WASM verifier reject tampered proofs, AKG-MMR-v1, unversioned proofs, and negative golden vectors", async () => {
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

  // Explicit rejection of legacy AKG-MMR-v1 profile in both TS tool and WASM verifier
  const v1Bundle = makeBundle();
  v1Bundle.mmr_proof.profile = "AKG-MMR-v1";
  assert.deepEqual(await verifyMmrTool(JSON.stringify(v1Bundle)), {
    valid: false,
  });
  assert.equal(
    wasm.verify_inclusion_proof_json(
      leaves[targetIndex],
      JSON.stringify(v1Bundle.mmr_proof),
      expectedRoot
    ),
    false,
    "WASM verifier must reject AKG-MMR-v1"
  );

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

  // All negative golden vectors (MMR-NEG-001 through MMR-NEG-004)
  for (const neg of negativeVectors) {
    if (neg.input.kind === "inclusion") {
      assert.equal(
        wasm.verify_inclusion_proof_json(
          neg.input.leaf_hex,
          JSON.stringify({
            profile: neg.input.profile,
            leaf_index: neg.input.leaf_index,
            total_leaves: neg.input.total_leaves,
            hashes: neg.input.hashes,
            directions: neg.input.directions,
          }),
          neg.input.expected_root_hex
        ),
        false,
        `${neg.id} must be rejected by WASM inclusion verifier`
      );
    } else if (neg.input.kind === "consistency") {
      assert.equal(
        wasm.verify_consistency_proof_json(
          neg.input.old_root_hex,
          neg.input.new_root_hex,
          JSON.stringify({
            profile: neg.input.profile,
            old_size: neg.input.old_size,
            new_size: neg.input.new_size,
            old_peaks: neg.input.old_peaks,
            right_siblings: neg.input.right_siblings,
            new_peaks: neg.input.new_peaks,
          })
        ),
        false,
        `${neg.id} must be rejected by WASM consistency verifier`
      );
    }
  }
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
