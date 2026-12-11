/**
 * The scaffold's consumer side of Papers Please secret release (plan §2.2;
 * spec §5). Exported as `@local/scaffold/secrets`. Everything here is inert
 * without a `VAULT` binding: `vaultClient` returns `undefined`.
 */
export {
  VAULT_CONTRACT,
  VAULT_LIMITS,
  isReleaseRef,
  isReleaseVersion,
  normaliseHost,
  type ConsumerApi,
  type ConsumerEntry,
  type Locator,
  type ReleasedField,
} from "@papers-please/contract";
export * as SECRET_TEXTS from "./texts";
export { SecretUnavailable, type SecretUnavailableCode } from "./errors";
export {
  vaultClient,
  VAULT_RPC_TIMEOUT_MS,
  MAX_LIST_PAGES,
  MAX_LEASE_SECONDS,
  type VaultClient,
  type VaultClientEnv,
  type VaultClientOptions,
  type VaultReleaseRequest,
  type VaultReleased,
} from "./vault-client";
export { selectEntry, locatorsCoverExact, normaliseTargetHost } from "./select";
export {
  SecretHolder,
  CHECK_TIMEOUT_MS,
  type HeldField,
  type HoldArgs,
  type HolderRun,
  type LiveGrant,
  type PurgeReason,
  type SecretHolderDeps,
} from "./holder";
export { scrub, scrubDeep, scrubForms, scrubber, REDACTED, SCRUB_MAX_DEPTH, SCRUB_MAX_ARRAY } from "./scrub";
