export * from "./verify";

export interface MobileWERPayload {
  version: number;
  deviceAttestationHash: string;
  appId: string;
  action: any;
  inputDigest: string;
  outputDigest: string;
  policyDigest: string;
}
