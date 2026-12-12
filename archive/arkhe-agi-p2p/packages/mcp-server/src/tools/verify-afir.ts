export async function verifyAfirTool(receiptJson: string): Promise<{ valid: boolean; error?: string }> {
  try {
    const parsed = JSON.parse(receiptJson);
    if (!parsed.session_id || !parsed.signature) {
      return { valid: false, error: "Invalid AFiR receipt structure" };
    }
    return { valid: true };
  } catch (err: any) {
    return { valid: false, error: err.message };
  }
}
