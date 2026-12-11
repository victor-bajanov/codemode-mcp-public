/**
 * The field syntax shared by release (flow.ts, which refuses anything else
 * as ENTRY_MALFORMED) and injection (injector.ts, which fails a request
 * closed if a held field ever breaks it). One definition, so the injector's
 * backstop can never be looser than release.
 */

/** RFC 9110 token: a cookie or header name (no `=`, `;`, `,`, space, CR, LF, NUL). */
export const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

/** A cookie value: RFC 6265 cookie-octets only (printable ASCII without
 *  space, `"`, `,`, `;`, `\`). */
export const COOKIE_VALUE = /^[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]+$/;

/** A cookie name: a `TOKEN` that does not start with `$` (RFC 2965
 *  attribute names such as `$Version`, which the injector's merge drops from
 *  the jar line and which a server may read as an attribute, not a cookie).
 *  Header names keep plain `TOKEN`. */
export const COOKIE_NAME = /^(?!\$)[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
