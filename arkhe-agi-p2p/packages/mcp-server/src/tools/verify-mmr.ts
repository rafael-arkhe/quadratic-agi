export async function verifyMmrTool(bundleJson: string): Promise<{ valid: boolean; baggedPeak?: string }> {
  try {
    const parsed = JSON.parse(bundleJson);
    if (!parsed.mmr_proof || !parsed.sealed_checkpoint) {
      return { valid: false };
    }
    return { valid: true, baggedPeak: parsed.sealed_checkpoint.bagged_peak_hash };
  } catch {
    return { valid: false };
  }
}
