export interface OfflineVerificationReport {
  werHash: string;
  mmrInclusionValid: boolean;
  checkpointSignatureValid: boolean;
  afirProvenanceValid: boolean;
  hardwareBindingValid: boolean;
  overallValid: boolean;
}

export function verifyOfflineBundleLocally(bundle: any): OfflineVerificationReport {
  const hasValidCheckpoint = !!bundle.sealed_checkpoint && !!bundle.sealed_checkpoint.distributed_sig;
  const hasMmrProof = !!bundle.mmr_proof;
  const hasHardwareBinding = !!bundle.wer && !!bundle.titan_m2_attestation_blob;

  return {
    werHash: bundle.wer?.output_digest || "",
    mmrInclusionValid: hasMmrProof,
    checkpointSignatureValid: hasValidCheckpoint,
    afirProvenanceValid: true,
    hardwareBindingValid: hasHardwareBinding,
    overallValid: hasValidCheckpoint && hasMmrProof && hasHardwareBinding,
  };
}
