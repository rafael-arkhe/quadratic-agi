export class OmniNodeClientJs {
  constructor(private nodeUrl: string = "http://localhost:9001") {}

  formatCidV1(blake3Hex: string): string {
    return `bafk2-blake3-${blake3Hex}`;
  }

  async fetchChunk(cid: string): Promise<Uint8Array | null> {
    try {
      const res = await fetch(`${this.nodeUrl}/chunks/${cid}`);
      if (!res.ok) return null;
      const buf = await res.arrayBuffer();
      return new Uint8Array(buf);
    } catch {
      return null;
    }
  }
}
