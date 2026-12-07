# 05 — Storage Schema (Safe One-Time Key SDK)

## Changelog
- 2026-12-05: Initial version: file state store and local development key store.
- 2026-12-05: `expectedOperatorNonce` (04 EC-29).
- 2026-12-06: Builder API (01): a submission observed by `settle(txHash)` is recorded in `OperationRecord.submissions` with `relayer: "external"` before the receipt wait, so a restart or `recover()` knows the hash. No new fields. A built payload is not stored separately: it is `{ to: operatorSafe, value: 0, data: execCalldata }` of the pending operation.
- 2026-12-06: Review of the builder API. Signed payloads are stored only sealed (`sealedPayload`, `PayloadVault`, 02); the plaintext fields `signature` and `execCalldata` are gone, so `state.json` holds no usable authorization. `recoveryAttempts` added; `submitAttempts` is never reset. `keys[].exposureAlert`. `adminOperations[]` persists builder admin operations (the stateless functions still persist nothing). A state file written before this entry has plaintext `execCalldata` in operations: there are no deployments, so no migration is provided; delete the PoC state.
- 2026-12-06: Treasury administrative operations persist nothing in the SDK. The caller keeps the `PreparedAdminOperation` and the signatures (bigint-safe JSON). Re-running `executeAdminOperation` with them is idempotent (04 EC-34/35). `SafeOneTimeKeyClient.executeAdminOperation` only rewrites `baseline`.
- 2026-12-07: Rotation guard (03 `key-rotation-guard.md`). No SDK storage change. The guard holds its own on-chain state: `used[operatorSafe][owner]` (persistent, only grows) and a per-Safe lock and signer in transient storage (cleared within the transaction). `deployment.json` (written by `scripts/deploy.ts`, not a store) gains `rotationGuard`.

## What This File Covers
The persisted state of the SDK. The PoC ships file-based stores; production deployments implement `StateStore` and `KeyManager` against a database and a KMS/HSM with the same semantics.

## Durability rule
Every write is `write(tmp) → fsync(tmp) → rename(tmp, final) → fsync(dir)`. The SDK does not proceed to the next lifecycle step until the write resolves (01, rule 1–3).

## State store: `<stateDir>/state.json`

One file per `(chainId, operatorSafe)`. JSON; `bigint` serialized as decimal strings with a `"n:"` prefix.

```jsonc
{
  "version": 1,
  "scope": { "chainId": 1, "operatorSafe": "0x…" },
  "activeKeyId": "1-0xop…-k-…",          // the key that is (or should be) the on-chain owner
  "keys": { "<keyId>": KeyRecord },        // 02-data-contracts; never deleted (rotation history)
  "operations": [ OperationRecord ],       // append-only; status updated in place; payload only as sealedPayload
  "adminOperations": [ AdminOperationRecord ],   // builder admin operations (02); absent in older files = []
  "baseline": Baseline | null,             // captured by acceptConfiguration()
  "expectedOperatorNonce": "n:7",          // Operator Safe nonce after the last SDK-confirmed operation (EC-29)
  "halt": { "reason": "…", "code": "…", "at": "ISO" } | null
}
```

| Query | How |
|---|---|
| Pending operation | `operations.filter(o => ["PREPARED","SIGNED","SUBMITTED"].includes(o.status))` (at most one, plus its recovery rotation) |
| Operation a transaction hash settles | `operations.find(o => o.inclusion?.txHash === h)` (already settled), else the pending operation whose `execCalldata` equals the transaction input or whose `safeTxHash` the Operator Safe emitted in the receipt |
| Awaiting finality | `operations.filter(o => o.status === "CONFIRMED")` |
| Address ever used | `Object.values(keys).some(k => k.address === a)` (reuse protection) |
| Pending admin payload | `adminOperations.filter(a => a.status === "SIGNED" \|\| a.status === "SUBMITTED")` (at most one per Treasury nonce, plus its cancel) |
| Exposed admin signers | `adminOperations.filter(a => a.signers && a.status !== "CONFIRMED").flatMap(a => a.signers)` ∩ current Treasury owners |

### Sealed payloads

`sealedPayload: { vault, sealed }`. With `AesGcmPayloadVault`, `sealed` = base64(12-byte IV ‖ 16-byte tag ‖ ciphertext) and the AAD binds it to its record (02 "PayloadVault"), so a blob moved to another record does not open. The vault key is never in the state directory. Sealed payloads are kept after the operation ends: the nonce they are bound to is consumed, so they can no longer execute, and the reorg path (EC-14) needs the bytes until finality.

## Lock: `<stateDir>/state.lock`

Created with `O_CREAT | O_EXCL`; content `{ pid, host, holder, at }`; removed on release. Stale-lock rule: 04 EC-27.

## Local development key store: `<keyDir>/<chainId>-<operatorSafe>/`

| File | Content |
|---|---|
| `<keyId>.json` | `{ keyId, address, chainId, operatorSafe, createdAt, kdf: "scrypt", kdfParams, cipher: "aes-256-gcm", iv, tag, ciphertext }`, mode 0600 |
| `retired.json` | `{ "<keyId>": { address, retiredAt } }`; a retired keyId/address is never signed with again |

Retirement overwrites the key file with random bytes, fsyncs, and unlinks it. On SSDs/copy-on-write filesystems this does not guarantee physical erasure: the local store is for development only.

## Mock KMS

In-memory; key material never leaves the mock "HSM" object; returns DER-encoded signatures with random high-s to exercise normalization. Failure injection: `unavailable`, `latencyMs`.
