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

test("WASM verifier passes all AKG-MMR-v2 golden vectors (empty, inclusion, consistency)", async () => {
  assert.ok(emptyMmrVector, "MMR-000 empty vector must exist");
  assert.equal(
    wasm.compute_mmr_root_json(JSON.stringify(emptyMmrVector.input.leaves)),
    emptyMmrVector.expected_output.root_hash_hex
  );

  assert.equal(mmrVectors.length, 7);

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
    assert.equal(generated.profile, PROFILE_V2, `${v.id} profile`);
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
        profile: PROFILE_V2,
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
        profile: PROFILE_V2,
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

test("strict default mode rejects tampered proofs, AKG-MMR-v1, arkhe-mmr/root/v1, unversioned, and mixed-profile proofs", async () => {
  const prevFlag = process.env[ALLOW_LEGACY_MMR_V1_ENV];
  delete process.env[ALLOW_LEGACY_MMR_V1_ENV];

  try {
    const v = mmrVectors.find((x) => x.id === "MMR-007");
    const leaves = v.input.leaves;
    const targetIndex = v.input.target_index;
    const expectedRoot = v.expected_output.root_hash_hex;
    const expectedHashes = v.expected_output.inclusion_proof_hashes;
    const expectedDirs = v.expected_output.inclusion_proof_directions;

    const makeBundle = (profile = PROFILE_V2) => ({
      mmr_proof: {
        profile,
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

    // Strict mode MUST reject AKG-MMR-v1
    const v1Bundle = makeBundle(LEGACY_PROFILE_V1);
    assert.deepEqual(await verifyMmrTool(JSON.stringify(v1Bundle)), {
      valid: false,
    });

    // Strict mode MUST reject arkhe-mmr/root/v1
    const evidenceV1Bundle = makeBundle("arkhe-mmr/root/v1");
    assert.deepEqual(await verifyMmrTool(JSON.stringify(evidenceV1Bundle)), {
      valid: false,
    });

    // Mixed checkpoint/proof profiles MUST be rejected
    const mixedBundle = makeBundle(PROFILE_V2);
    mixedBundle.sealed_checkpoint.profile = LEGACY_PROFILE_V1;
    assert.deepEqual(await verifyMmrTool(JSON.stringify(mixedBundle)), {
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

    // Golden negative vectors (MMR-NEG-001 through MMR-NEG-004)
    assert.equal(negativeVectors.length, 4);
    for (const neg of negativeVectors) {
      if (neg.input.kind === "inclusion") {
        const bundle = {
          mmr_proof: {
            profile: neg.input.profile,
            leaf: neg.input.leaf_hex,
            leaf_index: neg.input.leaf_index,
            total_leaves: neg.input.total_leaves,
            bagged_peak_hash: neg.input.expected_root_hex,
            hashes: neg.input.hashes,
            directions: neg.input.directions,
          },
          sealed_checkpoint: {
            total_leaves: neg.input.total_leaves,
            bagged_peak_hash: neg.input.expected_root_hex,
          },
        };
        assert.deepEqual(
          await verifyMmrTool(JSON.stringify(bundle)),
          { valid: false },
          `${neg.id} must be rejected`
        );
      } else if (neg.input.kind === "consistency") {
        assert.equal(
          wasm.verify_consistency_proof_json(
            neg.input.old_root_hex,
            neg.input.new_root_hex,
            JSON.stringify(neg.input)
          ),
          false,
          `${neg.id} must be rejected`
        );
      }
    }
  } finally {
    if (prevFlag === undefined) {
      delete process.env[ALLOW_LEGACY_MMR_V1_ENV];
    } else {
      process.env[ALLOW_LEGACY_MMR_V1_ENV] = prevFlag;
    }
  }
});

test("deprecation adapter allows AKG-MMR-v1 read-only verification only with explicit env flag and emits structured warning", async () => {
  const prevFlag = process.env[ALLOW_LEGACY_MMR_V1_ENV];
  process.env[ALLOW_LEGACY_MMR_V1_ENV] = "1";

  const warnings = [];
  const origWarn = console.warn;
  console.warn = (msg) => {
    warnings.push(String(msg));
  };

  try {
    const v = mmrVectors.find((x) => x.id === "MMR-007");
    const leaves = v.input.leaves;
    const targetIndex = v.input.target_index;
    const expectedRoot = v.expected_output.root_hash_hex;
    const expectedHashes = v.expected_output.inclusion_proof_hashes;
    const expectedDirs = v.expected_output.inclusion_proof_directions;

    // 1. AKG-MMR-v2 continues to pass with ZERO deprecation warnings
    const v2Bundle = {
      mmr_proof: {
        profile: PROFILE_V2,
        leaf: leaves[targetIndex],
        leaf_index: targetIndex,
        total_leaves: leaves.length,
        bagged_peak_hash: expectedRoot,
        siblings: [...expectedHashes],
        directions: [...expectedDirs],
      },
      sealed_checkpoint: {
        profile: PROFILE_V2,
        total_leaves: leaves.length,
        bagged_peak_hash: expectedRoot,
      },
    };
    assert.deepEqual(await verifyMmrTool(JSON.stringify(v2Bundle)), {
      valid: true,
      baggedPeak: expectedRoot,
    });
    assert.equal(warnings.length, 0, "AKG-MMR-v2 must not emit legacy warning");

    // 2. AKG-MMR-v1 is accepted when env flag is active and emits structured warning
    const v1Bundle = {
      mmr_proof: {
        profile: LEGACY_PROFILE_V1,
        leaf: leaves[targetIndex],
        leaf_index: targetIndex,
        total_leaves: leaves.length,
        bagged_peak_hash: expectedRoot,
        siblings: [...expectedHashes],
        directions: [...expectedDirs],
      },
      sealed_checkpoint: {
        profile: LEGACY_PROFILE_V1,
        total_leaves: leaves.length,
        bagged_peak_hash: expectedRoot,
      },
    };
    assert.deepEqual(await verifyMmrTool(JSON.stringify(v1Bundle)), {
      valid: true,
      baggedPeak: expectedRoot,
    });
    assert.equal(warnings.length, 1, "AKG-MMR-v1 must emit structured warning");
    const parsedWarning = JSON.parse(warnings[0]);
    assert.equal(parsedWarning.event, "mmr_legacy_profile_used");
    assert.equal(parsedWarning.level, "warn");
    assert.equal(parsedWarning.profile, LEGACY_PROFILE_V1);
    assert.equal(parsedWarning.target_profile, PROFILE_V2);
    assert.equal(parsedWarning.removal_date, LEGACY_MMR_V1_REMOVAL_DATE);
    assert.equal(parsedWarning.env_flag, ALLOW_LEGACY_MMR_V1_ENV);

    // 3. Even with legacy flag enabled, missing profile and mixed v1/v2 profiles MUST be rejected
    const missingProfile = {
      mmr_proof: {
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
    };
    assert.deepEqual(await verifyMmrTool(JSON.stringify(missingProfile)), {
      valid: false,
    });

    const mixedProfile = {
      ...v1Bundle,
      sealed_checkpoint: {
        ...v1Bundle.sealed_checkpoint,
        profile: PROFILE_V2,
      },
    };
    assert.deepEqual(await verifyMmrTool(JSON.stringify(mixedProfile)), {
      valid: false,
    });
  } finally {
    console.warn = origWarn;
    if (prevFlag === undefined) {
      delete process.env[ALLOW_LEGACY_MMR_V1_ENV];
    } else {
      process.env[ALLOW_LEGACY_MMR_V1_ENV] = prevFlag;
    }
  }
});
