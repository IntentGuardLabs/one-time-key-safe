import { redact, redactDeep } from "./vault.js";

export type ErrorCode =
  | "HALTED"
  | "LOCKED"
  | "CHAIN_MISMATCH"
  | "CONFIG_INVALID"
  | "KEY_MISMATCH"
  | "POLICY_VIOLATION"
  | "SIMULATION_FAILED"
  | "HASH_MISMATCH"
  | "SIGNING_FAILED"
  | "SIGNATURE_INVALID"
  | "SUCCESSOR_UNAVAILABLE"
  | "KEY_REUSE"
  | "SUBMISSION_FAILED"
  | "EXECUTION_FAILED"
  | "VERIFICATION_FAILED"
  | "RECEIPT_TIMEOUT"
  | "NOT_INITIALIZED"
  | "ADMIN_ROTATION_INVALID"
  | "ADMIN_STATE_CHANGED"
  | "OPERATION_PENDING"
  | "RECOVERY_REQUIRED"
  | "UNKNOWN_TRANSACTION";

export class SafeOneTimeKeyError extends Error {
  readonly details?: Record<string, unknown>;

  /** Message and details are redacted: a signed payload never travels in an error (blueprints/01 rule 9, 04 EC-45). */
  constructor(
    readonly code: ErrorCode,
    message: string,
    details?: Record<string, unknown>,
  ) {
    super(`[${code}] ${redact(message)}`);
    this.name = "SafeOneTimeKeyError";
    if (details !== undefined) this.details = redactDeep(details);
  }
}

export function isSafeOneTimeKeyError(e: unknown, code?: ErrorCode): e is SafeOneTimeKeyError {
  return e instanceof SafeOneTimeKeyError && (code === undefined || e.code === code);
}
