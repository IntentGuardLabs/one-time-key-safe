/** Key state machine (blueprints/01-pipeline-orchestration.md). Every transition goes through `transitionKey`. */
import type { KeyRecord, KeyState, OperationRecord, OperationStatus } from "./types.js";

export const KEY_TRANSITIONS: Readonly<Record<KeyState, readonly KeyState[]>> = {
  GENERATED: ["ACTIVE_UNEXPOSED", "ABANDONED"],
  ACTIVE_UNEXPOSED: ["SIGNATURE_CREATED", "COMPROMISED", "ABANDONED", "GENERATED"],
  SIGNATURE_CREATED: ["SUBMITTED", "EXPOSED_AUTHORIZED", "CONFIRMED", "COMPROMISED"],
  SUBMITTED: ["CONFIRMED", "EXPOSED_AUTHORIZED", "COMPROMISED"],
  CONFIRMED: ["FINALIZED", "EXPOSED_AUTHORIZED", "COMPROMISED"],
  FINALIZED: ["RETIRED"],
  EXPOSED_AUTHORIZED: ["SUBMITTED", "SIGNATURE_CREATED", "CONFIRMED", "COMPROMISED"],
  RETIRED: [],
  COMPROMISED: ["RETIRED"],
  ABANDONED: ["RETIRED"],
};

/** States in which the key has produced at least one signature. */
export const EXPOSED_STATES: readonly KeyState[] = [
  "SIGNATURE_CREATED",
  "SUBMITTED",
  "CONFIRMED",
  "FINALIZED",
  "EXPOSED_AUTHORIZED",
];

/** States in which the key may still be an on-chain owner. */
export const POSSIBLY_AUTHORIZED: readonly KeyState[] = [
  "ACTIVE_UNEXPOSED",
  "SIGNATURE_CREATED",
  "SUBMITTED",
  "EXPOSED_AUTHORIZED",
  "COMPROMISED",
];

export function now(): string {
  return new Date().toISOString();
}

export function transitionKey(rec: KeyRecord, to: KeyState, note?: string): void {
  if (rec.state === to) return;
  if (!KEY_TRANSITIONS[rec.state].includes(to)) {
    throw new Error(`illegal key transition ${rec.state} -> ${to} for ${rec.address}`);
  }
  const at = now();
  rec.state = to;
  rec.history.push(note ? { state: to, at, note } : { state: to, at });
  if (to === "SIGNATURE_CREATED" && !rec.firstSignatureAt) rec.firstSignatureAt = at;
  if (to === "CONFIRMED") rec.deauthorizedAt = at;
  if (to === "FINALIZED") rec.finalizedAt = at;
  if (to === "RETIRED") rec.retiredAt = at;
  if (to === "EXPOSED_AUTHORIZED") delete rec.deauthorizedAt; // reorg: authorized again
}

export function setOperationStatus(op: OperationRecord, status: OperationStatus, error?: string): void {
  op.status = status;
  op.updatedAt = now();
  if (error) op.error = error;
}

export function newKeyRecord(
  keyId: string,
  address: KeyRecord["address"],
  chainId: number,
  operatorSafe: KeyRecord["operatorSafe"],
  state: KeyState,
  note?: string,
): KeyRecord {
  const at = now();
  return {
    keyId,
    address,
    chainId,
    operatorSafe,
    state,
    createdAt: at,
    signatures: [],
    history: [note ? { state, at, note } : { state, at }],
  };
}
