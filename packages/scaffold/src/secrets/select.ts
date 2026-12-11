/**
 * Entry selection and the locator re-check (plan §2.2, spec §5.1 D15). The
 * consumer never chooses among entries: it uses the single entry with an
 * `exact` locator for the host, and a `subdomains` locator never counts.
 * Hosts go through the contract's `normaliseHost`, so the consumer reads
 * locators exactly as the vault Worker does.
 */
import { normaliseHost, type ConsumerEntry, type Locator } from "@papers-please/contract";

/** The normalised form of a bare host name, or `null` if it is not one. */
export function normaliseTargetHost(host: string): string | null {
  if (typeof host !== "string") return null;
  try {
    return normaliseHost(host);
  } catch {
    return null;
  }
}

function hasExact(locators: readonly Locator[], h: string): boolean {
  if (!Array.isArray(locators)) return false;
  for (const l of locators) {
    if (typeof l !== "object" || l === null || l.match !== "exact") continue;
    if (normaliseTargetHost(l.host) === h) return true;
  }
  return false;
}

/** Whether some `exact` locator names `host` (after normalisation). Used on
 *  the locators returned with a value: false means the value is dropped. */
export function locatorsCoverExact(locators: readonly Locator[], host: string): boolean {
  const h = normaliseTargetHost(host);
  return h !== null && hasExact(locators, h);
}

/** The single entry with an `exact` locator for `host`; `undefined` for none,
 *  several, or an invalid host. */
export function selectEntry<E extends ConsumerEntry>(entries: readonly E[], host: string): E | undefined {
  const h = normaliseTargetHost(host);
  if (h === null || !Array.isArray(entries)) return undefined;
  let found: E | undefined;
  for (const e of entries) {
    if (typeof e !== "object" || e === null || !hasExact(e.locators, h)) continue;
    if (found !== undefined) return undefined;
    found = e;
  }
  return found;
}
