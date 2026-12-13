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
  PROFILE_ID,
  verifyMmrTool,
  verifyMmrConsistencyTool,
} = require("../dist/tools/verify-mmr.js");
const wasm = require("../wasm/arkhe_mmr.js");

const goldenVectorsPath = path.resolve(
  __dirname,
  "../../../../../tests/golden_vectors.json"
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
const afirVectors = goldenVectors.vectors.filter(
  (v) => v.component === "AFiR Receipt ML-DSA-65"
);
const teeVectors = goldenVectors.vectors.filter(
  (v) => v.component === "TEE Collateral Decision"
);
const rfc0002Vectors = goldenVectors.vectors.filter(
  (v) => v.component === "RFC-0002 Conformance"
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

test("WASM module exports all 5 AKG-MMR-v2 functions", () => {
  assert.equal(PROFILE_ID, "AKG-MMR-v2");
  assert.equal(typeof wasm.compute_mmr_root_json, "function");
  assert.equal(typeof wasm.mmr_root_and_proof_json, "function");
  assert.equal(typeof wasm.mmr_consistency_proof_json, "function");
  assert.equal(typeof wasm.verify_inclusion_proof_json, "function");
  assert.equal(typeof wasm.verify_consistency_proof_json, "function");
});

test("golden_vectors.json follows golden-vectors-v2 schema with all 39 vectors including 17 AKG-MMR-v2 vectors", () => {
  assert.equal(
    goldenVectors.$schema,
    "https://arkhe.dev/schemas/golden-vectors-v2.json"
  );
  assert.equal(goldenVectors.version, "golden-vectors-v2");
  assert.equal(goldenVectors.vectors.length, 39);
  assert.ok(emptyMmrVector, "MMR-000 empty vector must be present");
  assert.equal(emptyMmrVector.id, "MMR-000");
  assert.equal(mmrVectors.length, 7, "expected 7 WormGraph MMR inclusion vectors");
  assert.equal(
    consistencyVectors.length,
    5,
    "expected 5 WormGraph MMR Consistency vectors"
  );
  assert.equal(
    negativeVectors.length,
    4,
    "expected 4 WormGraph MMR Negative vectors"
  );
  assert.equal(
    1 + mmrVectors.length + consistencyVectors.length + negativeVectors.length,
    17
  );
  assert.equal(afirVectors.length, 4);
  assert.equal(teeVectors.length, 5);
  assert.equal(rfc0002Vectors.length, 8);
});

test("WASM verifier and verifyMmrTool pass empty tree (MMR-000) and all 7 AKG-MMR-v2 inclusion golden vectors (MMR-001 through MMR-008)", async () => {
  assert.ok(emptyMmrVector, "MMR-000 vector must be present");
  assert.equal(
    wasm.compute_mmr_root_json(JSON.stringify(emptyMmrVector.input.leaves)),
    emptyMmrVector.expected_output.root_hash_hex,
    "MMR-000 empty root"
  );

  assert.equal(mmrVectors.length, 7, "expected 7 WormGraph MMR inclusion vectors");
  for (const v of mmrVectors) {
    const leaves = v.input.leaves;
    const targetIndex = v.input.target_index;
    const expectedRoot = v.expected_output.root_hash_hex;
    const expectedHashes = v.expected_output.inclusion_proof_hashes;
    const expectedDirs = v.expected_output.inclusion_proof_directions;
    const profile = v.expected_output.profile;

    // 1. Direct WASM root & proof generation matches golden vector under AKG-MMR-v2
    const generated = JSON.parse(
      wasm.mmr_root_and_proof_json(JSON.stringify(leaves), targetIndex)
    );
    assert.equal(generated.profile, PROFILE_ID, `${v.id} profile`);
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

    // 2. Direct WASM inclusion verification accepts AKG-MMR-v2 proof
    assert.equal(
      wasm.verify_inclusion_proof_json(
        leaves[targetIndex],
        JSON.stringify({
          profile: PROFILE_ID,
          leaf_index: targetIndex,
          total_leaves: leaves.length,
          hashes: expectedHashes,
          directions: expectedDirs,
        }),
        expectedRoot
      ),
      true,
      `${v.id} WASM verify_inclusion_proof_json`
    );

    // 3. verifyMmrTool accepts valid hex-encoded AKG-MMR-v2 bundle
    const hexBundle = {
      mmr_proof: {
        profile: PROFILE_ID,
        leaf: leaves[targetIndex],
        leaf_index: targetIndex,
        total_leaves: leaves.length,
        bagged_peak_hash: expectedRoot,
        siblings: expectedHashes,
        directions: expectedDirs,
      },
      sealed_checkpoint: {
        profile: PROFILE_ID,
        total_leaves: leaves.length,
        bagged_peak_hash: expectedRoot,
      },
    };
    const hexResult = await verifyMmrTool(JSON.stringify(hexBundle));
    assert.deepEqual(hexResult, { valid: true, baggedPeak: expectedRoot });

    // 4. verifyMmrTool accepts Rust serde Digest32 byte-array-encoded AKG-MMR-v2 bundle
    const rustBundle = {
      mmr_proof: {
        profile: PROFILE_ID,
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

test("WASM verifier and verifyMmrConsistencyTool pass all 5 AKG-MMR-v2 consistency golden vectors", async () => {
  assert.equal(
    consistencyVectors.length,
    5,
    "expected 5 WormGraph MMR Consistency vectors"
  );
  for (const v of consistencyVectors) {
    const generated = JSON.parse(
      wasm.mmr_consistency_proof_json(
        JSON.stringify(v.input.leaves),
        v.input.old_size
      )
    );
    assert.equal(generated.profile, PROFILE_ID, `${v.id} profile`);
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
      `${v.id} WASM verify_consistency_proof_json`
    );

    // 1. verifyMmrConsistencyTool accepts flat hex-encoded payload
    const flatHexResult = await verifyMmrConsistencyTool(
      JSON.stringify(generated)
    );
    assert.deepEqual(
      flatHexResult,
      {
        valid: true,
        oldRoot: v.expected_output.old_root_hex,
        newRoot: v.expected_output.new_root_hex,
      },
      `${v.id} flat hex consistency`
    );

    // 2. verifyMmrConsistencyTool accepts checkpoint-wrapped byte-array-encoded bundle
    const rustConsistencyBundle = {
      consistency_proof: {
        profile: PROFILE_ID,
        old_size: v.input.old_size,
        new_size: v.input.new_size,
        old_peaks: v.expected_output.old_peaks.map(hexToBytes),
        right_siblings: v.expected_output.right_siblings.map(hexToBytes),
        new_peaks: v.expected_output.new_peaks.map(hexToBytes),
      },
      old_checkpoint: {
        profile: PROFILE_ID,
        total_leaves: v.input.old_size,
        bagged_peak_hash: hexToBytes(v.expected_output.old_root_hex),
      },
      new_checkpoint: {
        profile: PROFILE_ID,
        total_leaves: v.input.new_size,
        bagged_peak_hash: hexToBytes(v.expected_output.new_root_hex),
      },
    };
    const rustConsistencyResult = await verifyMmrConsistencyTool(
      JSON.stringify(rustConsistencyBundle)
    );
    assert.deepEqual(
      rustConsistencyResult,
      {
        valid: true,
        oldRoot: v.expected_output.old_root_hex,
        newRoot: v.expected_output.new_root_hex,
      },
      `${v.id} byte-array consistency`
    );
  }
});

test("verifyMmrTool, verifyMmrConsistencyTool, and WASM verifier reject tampered proofs, AKG-MMR-v1, unversioned proofs, and all 4 negative golden vectors", async () => {
  assert.equal(
    negativeVectors.length,
    4,
    "expected 4 WormGraph MMR Negative vectors"
  );
  const v = mmrVectors.find((x) => x.id === "MMR-007");
  assert.ok(v, "MMR-007 vector must be present");
  const leaves = v.input.leaves;
  const targetIndex = v.input.target_index;
  const expectedRoot = v.expected_output.root_hash_hex;
  const expectedHashes = v.expected_output.inclusion_proof_hashes;
  const expectedDirs = v.expected_output.inclusion_proof_directions;
  const profile = v.expected_output.profile;

  const makeBundle = () => ({
    mmr_proof: {
      profile: PROFILE_ID,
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

  // Malformed JSON must not throw
  assert.deepEqual(await verifyMmrTool("{not-valid-json"), { valid: false });
  assert.deepEqual(await verifyMmrConsistencyTool("{not-valid-json"), {
    valid: false,
  });

  // Consistency rejection cases: AKG-MMR-v1, unversioned, tampered root/siblings
  const cv = consistencyVectors.find((x) => x.id === "MMR-CONS-003-007");
  assert.ok(cv, "MMR-CONS-003-007 vector must be present");
  const makeConsistencyBundle = () => ({
    profile: PROFILE_ID,
    old_size: cv.input.old_size,
    new_size: cv.input.new_size,
    old_root_hex: cv.expected_output.old_root_hex,
    new_root_hex: cv.expected_output.new_root_hex,
    old_peaks: [...cv.expected_output.old_peaks],
    right_siblings: [...cv.expected_output.right_siblings],
    new_peaks: [...cv.expected_output.new_peaks],
  });

  const v1Consistency = makeConsistencyBundle();
  v1Consistency.profile = "AKG-MMR-v1";
  assert.deepEqual(
    await verifyMmrConsistencyTool(JSON.stringify(v1Consistency)),
    { valid: false }
  );

  const unversionedConsistency = makeConsistencyBundle();
  delete unversionedConsistency.profile;
  assert.deepEqual(
    await verifyMmrConsistencyTool(JSON.stringify(unversionedConsistency)),
    { valid: false }
  );

  const tamperedConsistency = makeConsistencyBundle();
  tamperedConsistency.right_siblings[0] = flipFirstByteHex(
    tamperedConsistency.right_siblings[0]
  );
  assert.deepEqual(
    await verifyMmrConsistencyTool(JSON.stringify(tamperedConsistency)),
    { valid: false }
  );

  const badNewRootConsistency = makeConsistencyBundle();
  badNewRootConsistency.new_root_hex = flipFirstByteHex(
    badNewRootConsistency.new_root_hex
  );
  assert.deepEqual(
    await verifyMmrConsistencyTool(JSON.stringify(badNewRootConsistency)),
    { valid: false }
  );
  // All 4 negative golden vectors (MMR-NEG-001 through MMR-NEG-004)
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
      assert.deepEqual(
        await verifyMmrTool(
          JSON.stringify({
            mmr_proof: {
              profile: neg.input.profile,
              leaf: neg.input.leaf_hex,
              leaf_index: neg.input.leaf_index,
              total_leaves: neg.input.total_leaves,
              hashes: neg.input.hashes,
              directions: neg.input.directions,
            },
            sealed_checkpoint: {
              total_leaves: neg.input.total_leaves,
              bagged_peak_hash: neg.input.expected_root_hex,
            },
          })
        ),
        { valid: false },
        `${neg.id} must be rejected by verifyMmrTool`
      );
    } else if (neg.input.kind === "consistency") {
      const proofPayload = {
        profile: neg.input.profile,
        old_size: neg.input.old_size,
        new_size: neg.input.new_size,
        old_peaks: neg.input.old_peaks,
        right_siblings: neg.input.right_siblings,
        new_peaks: neg.input.new_peaks,
      };
      assert.equal(
        wasm.verify_consistency_proof_json(
          neg.input.old_root_hex,
          neg.input.new_root_hex,
          JSON.stringify(proofPayload)
        ),
        false,
        `${neg.id} must be rejected by WASM consistency verifier`
      );
      assert.deepEqual(
        await verifyMmrConsistencyTool(
          JSON.stringify({
            ...proofPayload,
            old_root_hex: neg.input.old_root_hex,
            new_root_hex: neg.input.new_root_hex,
          })
        ),
        { valid: false },
        `${neg.id} must be rejected by verifyMmrConsistencyTool`
      );
    }
  }
});

test("Node verifier validates AFiR ML-DSA-65, TEE fail-closed, and RFC-0002 v2 vector contracts", () => {
  // 1. AFiR ML-DSA-65 key/signature sizes and FIPS 204 context framing
  for (const v of afirVectors) {
    assert.equal(v.input.algorithm, "ML-DSA-65");
    assert.equal(v.input.public_key_hex.length, 1952 * 2, `${v.id} pk len`);
    assert.equal(v.input.signature_hex.length, 3309 * 2, `${v.id} sig len`);
    assert.equal(
      Buffer.from(v.input.fips204_context, "ascii").toString("hex"),
      v.input.fips204_context_hex,
      `${v.id} context hex`
    );
  }

  // 2. TEE collateral decision state machine + TEE-03 invariant
  for (const v of teeVectors) {
    const { pccs_available, cache_present, cache_age_secs, ttl_secs, policy } =
      v.input;
    let decision;
    if (pccs_available) {
      decision = { accepted: true, validity: "Fresh", degraded: false, error: null };
    } else if (!cache_present) {
      decision = {
        accepted: false,
        validity: null,
        degraded: null,
        error: "NoCollateralAvailable",
      };
    } else if (cache_age_secs <= ttl_secs) {
      decision = {
        accepted: true,
        validity: "LocalCache",
        degraded: true,
        error: null,
      };
    } else if (policy === "AllowStaleDegraded") {
      decision = {
        accepted: true,
        validity: "StaleCache",
        degraded: true,
        error: null,
      };
    } else {
      decision = {
        accepted: false,
        validity: null,
        degraded: null,
        error: "StaleCollateralRejected",
      };
    }
    assert.deepEqual(decision, v.expected_output, `${v.id} TEE decision`);
    if (!pccs_available && decision.accepted) {
      assert.notEqual(decision.validity, "Fresh", `${v.id} TEE-03 violation`);
      assert.equal(decision.degraded, true, `${v.id} TEE-03 degraded`);
    }
  }

  // 3. RFC-0002 domain separators & semantic conformance cases
  const domVec = rfc0002Vectors.find((v) => v.id === "RFC0002-DOM-001");
  assert.ok(domVec);
  assert.equal(Object.keys(domVec.expected_output.separators).length, 8);
  for (const [name, spec] of Object.entries(domVec.expected_output.separators)) {
    assert.equal(spec.hex.length, spec.byte_len * 2, `${name} byte_len`);
    assert.ok(spec.hex.endsWith("00"), `${name} NUL terminator`);
  }

  const c04 = rfc0002Vectors.find((v) => v.id === "RFC0002-C04");
  assert.equal(c04.input.author, c04.input.verifier);
  assert.equal(c04.expected_output.decision, "REJECTED");

  const c07 = rfc0002Vectors.find((v) => v.id === "RFC0002-C07");
  assert.ok(c07.input.now > c07.input.verified_at + c07.input.max_age_secs);
  assert.equal(c07.expected_output.decision, "INSUFFICIENT");

  const c16 = rfc0002Vectors.find((v) => v.id === "RFC0002-C16");
  assert.equal(c16.input.environment, "production");
  assert.equal(c16.input.evidence_class, "bootstrap");
  assert.equal(c16.expected_output.decision, "REJECTED");

  const c20 = rfc0002Vectors.find((v) => v.id === "RFC0002-C20");
  assert.equal(c20.expected_output.decision, "DISPUTED");
  assert.equal(c20.expected_output.reason, "CE-4a");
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
