//! Categorias 3 a 6: vetores normativos WormGraph MMR (`AKG-MMR-v2`) —
//! vazio, inclusão, consistência, negativos fail-closed e ancoragem no WormGraph.

use arkhe_core::evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader};
use arkhe_core::Digest32;
use arkhe_mmr::{verify_consistency_proof, Mmr};
use arkhe_wormgraph::WormGraph;

use super::verifier::{
    decode_hex_32, json_str_array, load_golden_vectors, ArkheVerifier, GoldenVector,
    NativeVerifier, WasmVerifier,
};

pub fn verify_empty_vector(v: &GoldenVector, verifiers: &[(&str, &dyn ArkheVerifier)]) {
    let leaves = json_str_array(&v.input["leaves"]);
    let expected_root = v.expected_output["root_hash_hex"].as_str().unwrap();
    for (name, verifier) in verifiers {
        assert_eq!(
            verifier.mmr_root_only(&leaves),
            expected_root,
            "{name} empty MMR root failed on {}",
            v.id
        );
    }
}

pub fn verify_inclusion_vector(v: &GoldenVector, verifiers: &[(&str, &dyn ArkheVerifier)]) {
    let leaves = json_str_array(&v.input["leaves"]);
    let index = v.input["target_index"].as_u64().unwrap() as usize;
    let profile = v.expected_output["profile"].as_str().unwrap();
    let expected_root = v.expected_output["root_hash_hex"].as_str().unwrap();
    let expected_hashes = json_str_array(&v.expected_output["inclusion_proof_hashes"]);
    let expected_dirs = json_str_array(&v.expected_output["inclusion_proof_directions"]);
    let mut tampered_leaf = decode_hex_32(&leaves[index]).expect("valid 32-byte leaf hex");
    tampered_leaf[0] ^= 0x01;
    let tampered_leaf_hex = hex::encode(tampered_leaf);

    for (name, verifier) in verifiers {
        let (actual_root, actual_hashes, actual_dirs) = verifier.mmr_root(&leaves, index);
        assert_eq!(
            actual_root, expected_root,
            "{name} MMR root failed on {}",
            v.id
        );
        assert_eq!(
            actual_hashes, expected_hashes,
            "{name} MMR proof hashes failed on {}",
            v.id
        );
        assert_eq!(
            actual_dirs, expected_dirs,
            "{name} MMR proof directions failed on {}",
            v.id
        );
        assert!(
            verifier.verify_mmr_proof(
                profile,
                &leaves[index],
                index as u64,
                leaves.len() as u64,
                &actual_hashes,
                &actual_dirs,
                &actual_root,
            ),
            "{name} MMR proof verification failed on {}",
            v.id
        );

        // Verificação negativa: folha adulterada deve falhar fechada.
        assert!(
            !verifier.verify_mmr_proof(
                profile,
                &tampered_leaf_hex,
                index as u64,
                leaves.len() as u64,
                &actual_hashes,
                &actual_dirs,
                &actual_root,
            ),
            "{name} verifier accepted tampered leaf on {}",
            v.id
        );
    }
}

pub fn verify_consistency_vector(v: &GoldenVector, verifiers: &[(&str, &dyn ArkheVerifier)]) {
    let leaves = json_str_array(&v.input["leaves"]);
    let old_size = v.input["old_size"].as_u64().unwrap();
    let new_size = v.input["new_size"].as_u64().unwrap();
    let profile = v.expected_output["profile"].as_str().unwrap();
    let expected_old_root = v.expected_output["old_root_hex"].as_str().unwrap();
    let expected_new_root = v.expected_output["new_root_hex"].as_str().unwrap();
    let expected_old_peaks = json_str_array(&v.expected_output["old_peaks"]);
    let expected_right_sibs = json_str_array(&v.expected_output["right_siblings"]);
    let expected_new_peaks = json_str_array(&v.expected_output["new_peaks"]);

    for (name, verifier) in verifiers {
        let (old_root, new_root, old_peaks, right_sibs, new_peaks) =
            verifier.mmr_consistency(&leaves, old_size as usize);
        assert_eq!(
            old_root, expected_old_root,
            "{name} old_root failed on {}",
            v.id
        );
        assert_eq!(
            new_root, expected_new_root,
            "{name} new_root failed on {}",
            v.id
        );
        assert_eq!(
            old_peaks, expected_old_peaks,
            "{name} old_peaks failed on {}",
            v.id
        );
        assert_eq!(
            right_sibs, expected_right_sibs,
            "{name} right_siblings failed on {}",
            v.id
        );
        assert_eq!(
            new_peaks, expected_new_peaks,
            "{name} new_peaks failed on {}",
            v.id
        );
        assert!(
            verifier.verify_mmr_consistency(
                profile,
                old_size,
                new_size,
                &old_root,
                &new_root,
                &old_peaks,
                &right_sibs,
                &new_peaks,
            ),
            "{name} consistency verification failed on {}",
            v.id
        );
    }
}

pub fn verify_negative_vector(v: &GoldenVector, verifiers: &[(&str, &dyn ArkheVerifier)]) {
    let expected_valid = v.expected_output["valid"].as_bool().unwrap();
    assert!(!expected_valid, "negative vector must expect valid=false");
    let kind = v.input["kind"].as_str().unwrap();
    let profile = v.input["profile"].as_str().unwrap();

    for (name, verifier) in verifiers {
        let actual = match kind {
            "inclusion" => verifier.verify_mmr_proof(
                profile,
                v.input["leaf_hex"].as_str().unwrap(),
                v.input["leaf_index"].as_u64().unwrap(),
                v.input["total_leaves"].as_u64().unwrap(),
                &json_str_array(&v.input["hashes"]),
                &json_str_array(&v.input["directions"]),
                v.input["expected_root_hex"].as_str().unwrap(),
            ),
            "consistency" => verifier.verify_mmr_consistency(
                profile,
                v.input["old_size"].as_u64().unwrap(),
                v.input["new_size"].as_u64().unwrap(),
                v.input["old_root_hex"].as_str().unwrap(),
                v.input["new_root_hex"].as_str().unwrap(),
                &json_str_array(&v.input["old_peaks"]),
                &json_str_array(&v.input["right_siblings"]),
                &json_str_array(&v.input["new_peaks"]),
            ),
            other => panic!("unknown negative vector kind: {other}"),
        };
        assert!(
            !actual,
            "{name} verifier erroneously accepted negative vector {}",
            v.id
        );
    }
}

#[test]
fn verify_mmr_golden_vectors() {
    let vectors = load_golden_vectors();
    let native = NativeVerifier::new();
    let wasm = WasmVerifier::new();
    let verifiers: [(&str, &dyn ArkheVerifier); 2] = [("Native", &native), ("WASM", &wasm)];

    let mut empty_checked = 0usize;
    let mut inclusion_checked = 0usize;
    let mut consistency_checked = 0usize;
    let mut negative_checked = 0usize;

    for v in &vectors.vectors {
        match v.component.as_str() {
            "WormGraph MMR Empty" => {
                verify_empty_vector(v, &verifiers);
                empty_checked += 1;
            }
            "WormGraph MMR" => {
                verify_inclusion_vector(v, &verifiers);
                inclusion_checked += 1;
            }
            "WormGraph MMR Consistency" => {
                verify_consistency_vector(v, &verifiers);
                consistency_checked += 1;
            }
            "WormGraph MMR Negative" => {
                verify_negative_vector(v, &verifiers);
                negative_checked += 1;
            }
            _ => {}
        }
    }

    assert_eq!(empty_checked, 1, "Expected 1 empty MMR vector (MMR-000)");
    assert_eq!(inclusion_checked, 7, "Expected 7 MMR inclusion vectors");
    assert_eq!(consistency_checked, 5, "Expected 5 MMR consistency vectors");
    assert_eq!(
        negative_checked, 4,
        "Expected 4 negative MMR tamper vectors"
    );
}

#[tokio::test]
async fn wormgraph_anchors_golden_mmr_prefixes_and_verifies_consistency() {
    let vectors = load_golden_vectors();
    let mut snapshots: Vec<(usize, [u8; 32])> = Vec::new();
    let mut full_leaves: Vec<[u8; 32]> = Vec::new();

    for v in &vectors.vectors {
        if v.component == "WormGraph MMR" {
            let leaves: Vec<[u8; 32]> = v.input["leaves"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| decode_hex_32(s.as_str().unwrap()).expect("valid 32-byte leaf hex"))
                .collect();
            let root = decode_hex_32(v.expected_output["root_hash_hex"].as_str().unwrap())
                .expect("valid 32-byte root hex");
            if leaves.len() > full_leaves.len() {
                full_leaves = leaves;
            }
            snapshots.push((v.input["leaves"].as_array().unwrap().len(), root));
        }
    }

    let mut mmr = Mmr::new();
    for leaf in &full_leaves {
        mmr.append(*leaf);
    }
    let final_root = mmr.root();

    let graph = WormGraph::new();
    let mut previous_record: Option<Digest32> = None;

    for &(old_size, old_root) in &snapshots {
        let proof = mmr
            .generate_consistency_proof(old_size)
            .expect("consistency proof for golden prefix");
        assert!(
            verify_consistency_proof(&old_root, &final_root, &proof),
            "offline consistency proof failed for golden prefix size={old_size}"
        );

        let mut envelope = EvidenceEnvelope {
            record_hash: Digest32::ZERO,
            kind: format!("golden-mmr-prefix:{old_size}"),
            subject: Digest32(final_root),
            payload_digest: Digest32(old_root),
            policy_digest: None,
            causal_parents: previous_record.into_iter().collect(),
        };
        envelope.record_hash = WormGraph::compute_record_hash(&envelope);

        // Verificação negativa fail-closed: record_hash adulterado deve ser rejeitado.
        let mut tampered = envelope.clone();
        tampered.record_hash.0[0] ^= 0x01;
        let err = graph
            .append_verified(tampered)
            .await
            .expect_err("WormGraph must reject tampered record_hash");
        assert!(
            err.contains("envelope record_hash does not match canonical digest"),
            "unexpected error message: {err}"
        );

        let committed = graph.append_verified(envelope.clone()).await.unwrap();
        assert_eq!(committed, envelope.record_hash);
        let loaded = graph
            .get(envelope.record_hash)
            .await
            .unwrap()
            .expect("anchored golden prefix must be readable from canonical WormGraph");
        assert_eq!(loaded, envelope);
        previous_record = Some(envelope.record_hash);
    }
}
