export async function getProvenanceTool(sessionId: string): Promise<{ sessionId: string; route: string; postQuantum: boolean }> {
  return {
    sessionId,
    route: "AFiR-ML-DSA-65",
    postQuantum: true,
  };
}
