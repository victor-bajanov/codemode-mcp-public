/**
 * The one error the secrets package throws (plan §2.2). Its message is
 * always a `texts.ts` constant, chosen by `code` from a closed union: no
 * vault text, value, label or cause is ever attached.
 */
import { ToolError } from "../elicit";
import * as T from "./texts";

export type SecretUnavailableCode =
  | "no-release"
  | "unavailable"
  | "no-single-entry"
  | "entry-changed"
  | "grant-invalid"
  | "too-short"
  | "host-invalid";

const TEXT: Readonly<Record<SecretUnavailableCode, string>> = Object.freeze({
  "no-release": T.NO_RELEASE,
  unavailable: T.VAULT_UNAVAILABLE,
  "no-single-entry": T.NO_SINGLE_ENTRY,
  "entry-changed": T.ENTRY_CHANGED,
  "grant-invalid": T.GRANT_INVALID,
  "too-short": T.TOO_SHORT,
  "host-invalid": T.HOST_INVALID,
});

export class SecretUnavailable extends ToolError {
  readonly code: SecretUnavailableCode;
  constructor(code: SecretUnavailableCode) {
    // An unknown code (a bug, or `as` abuse) still yields fixed text.
    const known = Object.hasOwn(TEXT, code);
    super(known ? TEXT[code] : T.VAULT_UNAVAILABLE);
    this.name = "SecretUnavailable";
    this.code = known ? code : "unavailable";
  }
}
