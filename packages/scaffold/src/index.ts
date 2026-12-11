export type { ApiProvider, UpstreamTransport, TransportMeta, TransportContext } from "./api-provider.js";
export { hintFromSpecInfo } from "./api-provider.js";
export { resolveOperation, findShadowConflicts, type ShadowConflict } from "./path-matcher.js";
export { truncateForReturn, stringifyForMcpResult } from "./truncate.js";
export { auditLog, type AuditEntry } from "./audit.js";
export {
  handleUpstreamRequest,
  type UpstreamCtx,
  type HandleArgs,
} from "./request-handler.js";
export { mostRestrictive } from "./restrict";
export {
  createUpstreamLookup,
  MAX_UPSTREAM_LOOKUPS,
  MAX_UPSTREAM_LOOKUP_LIMIT,
  UpstreamLookupError,
  type UpstreamLookupSession,
} from "./upstream-lookup.js";
export type { UpstreamLookup, UpstreamLookupResult } from "@local/shared";
export { encodeLookupPath } from "@local/shared";
export {
  collectUntrustedPointers,
  fenceUntrusted,
  UNTRUSTED_OPEN,
  UNTRUSTED_CLOSE,
  type Pointer,
} from "./untrusted-fence.js";
export {
  annotateSpecWithSurfaceReview,
  SURFACE_REVIEW_MARKER,
  SURFACE_REVIEW_SUMMARY_MARKER,
  type AnnotatableSpec,
} from "./annotate-spec.js";
export type { UpstreamRateLimit, ReadRateLimit } from "./rate-limit.js";
export {
  getOrRefreshAccessToken,
  hashRefreshToken,
  type GrantSlot,
  type RefreshTokenStorage,
  type RefreshArgs,
} from "./refresh.js";
export { type TokenRotation, type UpstreamTokenResponse, type CompleteAuthHookArgs } from "./api-provider.js";
export { createOAuthHandler } from "./oauth-handler.js";
// buildExecuteAddendum is LEGACY: since description-budget-docs-surface no
// client-visible description is built from it (init() serves the compact
// descriptions + docs tool instead). Kept exported for reference and for
// pre-existing provider tests; candidate for removal — see the plan's
// follow-ups.
export {
  createProviderMcpAgent,
  buildExecuteAddendum,
  type ProviderEnv,
} from "./mcp-agent-factory.js";
export { DOC_SECTIONS, buildProviderDocs, type DocSection } from "./descriptions/docs.js";
export {
  buildCompactExecuteDescription,
  COMPACT_SEARCH_DESCRIPTION,
  buildCompactRegisterFileHandleDescription,
} from "./descriptions/compact.js";
export { setupProvider } from "./setup-provider.js";
export {
  createTokenBrokerDO,
  type TokenBrokerStub,
  type TokenBrokerArgs,
} from "./token-broker.js";
export {
  runElicitation,
  type RunElicitationArgs,
  ToolError,
  cleanDialogText,
  MAX_DIALOG_FACTS,
  MAX_DIALOG_ITEMS,
  DIALOG_ITEM_MAX,
  FACT_VALUE_MAX,
} from "./elicit.js";
export {
  ITEM_GROUP_PREFIX,
  ITEM_GROUP_KEY_MAX,
  ITEM_GROUP_ITEM_MAX,
  groupedItem,
  parseGroupedItem,
} from "./item-group.js";
export { allowPiiInLogs, debugElicit, debugLog, assertSecrets, type ScaffoldSecrets } from "./config.js";
export * as staging from "./staging/index.js";
export { readStagingConfig, resolveEndpoints, type ResolvedEndpoints } from "./config.js";
export {
  readOAuthRateLimitConfig,
  readOAuthHardeningConfig,
  type OAuthRateLimitConfig,
} from "./config.js";
export {
  enforceOAuthHardening,
  checkRateLimit,
  readBodyCapped,
  withNoStore,
  type HardeningConfig,
  type RateLimitStore,
  type RateLimitConfig,
} from "./oauth-hardening.js";
export {
  APPROVAL_CONTRACT,
  approvalGate,
  ApprovalUnavailable,
  type ApprovalGate,
  type ApprovalUnavailableReason,
  type CallerSource,
  type GateOutcome,
  type GateRequest,
  type ProviderApi,
} from "./approval/index.js";
export type { ReleaseCapableGate, ReleaseRequest } from "./approval/gate.js";
export type { GrantCheck } from "./approval/client.js";
export type { SurfaceReviewApproval } from "@local/shared";
