/**
 * The scaffold's caller side of Papers Please (integration design §4).
 * Everything here is inert without an `APPROVALS` binding: `approvalGate`
 * returns `undefined` and nothing else runs.
 */
export {
  APPROVAL_CONTRACT,
  approvalRef,
  type ApprovalRequest,
  type Caller,
  type Display,
  type GetApprovalResult,
  type ProviderApi,
  type RequestResult,
  type Target,
} from "@papers-please/contract";
export {
  approvalGate,
  unavailableMessage,
  type ApprovalGate,
  type ApprovalGateOptions,
  type CallerClaim,
  type CallerSource,
  type GateOutcome,
  type GateRequest,
} from "./gate";
export {
  approvalClient,
  ApprovalUnavailable,
  APPROVAL_RPC_TIMEOUT_MS,
  AWAIT_RPC_GRACE_MS,
  type ApprovalClient,
  type ApprovalUnavailableReason,
} from "./client";
export {
  canonicalRequestBytes,
  DIGEST_HEX_RE,
  displayDigestHex,
  idempotencyKeyOf,
  requestDigestHex,
  REQUEST_DIGEST_DOMAIN,
  sha256Hex,
  type DigestBody,
  type DigestMultipartPart,
  type DigestSegment,
  type DigestStagedFile,
  type DigestStagedMultipartPart,
  type RequestDigestFields,
} from "./digest";
export { toContractDisplay, cutUtf16, middleCutUtf16, type DisplayParts } from "./display";
export { actionFor, specSummaryOf, targetFor } from "./describe";
export { clientLabelOf, sessionRefOf, SESSION_REF_DOMAIN } from "./caller";
