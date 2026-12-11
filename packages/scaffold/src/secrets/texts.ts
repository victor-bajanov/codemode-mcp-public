/**
 * The scaffold's fixed texts for secret release (plan §2.13). These are the
 * only words about a stored credential that reach the model. None is ever
 * built from vault or upstream text, and none carries a value or a label.
 * The browser provider's own texts (password, untagged and malformed fields,
 * browser and CDP failures) live in `packages/providers/browser/src/texts.ts`.
 */
export const NO_RELEASE = "This deployment cannot release stored credentials";
export const VAULT_UNAVAILABLE = "The credential store is unavailable; try again later";
export const NO_SINGLE_ENTRY =
  "No single stored credential matches this host. Keep exactly one vault entry whose locator is exactly this host (delete an entry or change its locators), then try again";
export const ENTRY_CHANGED = "The stored credential changed or no longer matches this host; look it up again";
export const GRANT_INVALID = "The approval for this credential is no longer valid; request it again";
export const TOO_SHORT = "The stored credential is too short to be handled safely (at least 8 characters)";
export const HOST_INVALID = "The host must be a lower-case host name without scheme, port or path";
