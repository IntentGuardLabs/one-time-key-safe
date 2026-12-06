/**
 * Exposure durations from persisted state (blueprints/01 "Exposure monitoring", 04 EC-43). Pure functions: the client
 * raises the alerts, the exposure report lists the payloads.
 */
import type { Address, ExposureAlertLevel, ExposureReport, KeyRecord, KeyState, OperationRecord, StoreState } from "./types.js";

/** The active key has signed and may still be the owner. */
export const EXPOSED_AUTHORIZED_STATES: readonly KeyState[] = ["SIGNATURE_CREATED", "SUBMITTED", "EXPOSED_AUTHORIZED"];

export const DEFAULT_EXPOSURE_ALERTS = { warningAfterMs: 300_000, criticalAfterMs: 1_800_000 } as const;

const RANK: Record<ExposureAlertLevel, number> = { warning: 1, critical: 2 };

export function exposureLevel(ms: number, t: { warningAfterMs: number; criticalAfterMs: number }): ExposureAlertLevel | undefined {
  if (ms >= t.criticalAfterMs) return "critical";
  if (ms >= t.warningAfterMs) return "warning";
  return undefined;
}

/** True when `next` is a higher level than the one already raised. */
export function escalates(next: ExposureAlertLevel | undefined, raised: ExposureAlertLevel | undefined): next is ExposureAlertLevel {
  return next !== undefined && RANK[next] > (raised ? RANK[raised] : 0);
}

export function activeKeyExposure(state: StoreState, nowMs: number): { key: KeyRecord; since: string; exposedForMs: number } | undefined {
  const key = state.activeKeyId ? state.keys[state.activeKeyId] : undefined;
  if (!key || !EXPOSED_AUTHORIZED_STATES.includes(key.state) || !key.firstSignatureAt) return undefined;
  return { key, since: key.firstSignatureAt, exposedForMs: Math.max(0, nowMs - Date.parse(key.firstSignatureAt)) };
}

/** When the operation's signature was produced (from the signer's record). */
export function signedAtOf(state: StoreState, op: OperationRecord): string | undefined {
  return state.keys[op.signerKeyId]?.signatures.find((x) => x.operationId === op.id)?.at;
}

export function pendingPayloads(state: StoreState, nowMs: number): ExposureReport["pendingPayloads"] {
  const age = (at?: string) => (at ? { signedAt: at, exposedForMs: Math.max(0, nowMs - Date.parse(at)) } : {});
  const operator = state.operations
    .filter((o) => (o.status === "SIGNED" || o.status === "SUBMITTED") && o.sealedPayload)
    .map((o) => ({
      kind: "operator" as const,
      id: o.id,
      status: o.status,
      signers: [state.keys[o.signerKeyId]?.address].filter((a): a is Address => Boolean(a)),
      ...age(signedAtOf(state, o)),
      submitted: o.submissions.length > 0,
      submitAttempts: o.submitAttempts,
      recoveryAttempts: o.recoveryAttempts ?? 0,
    }));
  const admin = (state.adminOperations ?? [])
    .filter((a) => (a.status === "SIGNED" || a.status === "SUBMITTED") && a.sealedPayload)
    .map((a) => ({
      kind: "admin" as const,
      id: a.safeTxHash,
      status: a.status,
      signers: a.signers ?? [],
      ...age(a.signedAt),
      submitted: a.submissions.length > 0,
      submitAttempts: a.submitAttempts,
    }));
  return [...operator, ...admin];
}
