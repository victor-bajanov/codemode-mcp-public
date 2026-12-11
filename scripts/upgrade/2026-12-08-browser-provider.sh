#!/usr/bin/env bash
# Upgrade: the browser provider (apps/browser, deployments browser-dev and
# browser). The live check that follows is
# docs/runbooks/browser-provider-live-check.md (in the source repository; not
# in the public release).
#
# A new Worker: its OAUTH_KV namespace and the Access app on /authorize come
# from tofu (module.browser_dev / module.browser), its secrets from
# `wrangler secret put`, then it is deployed. Per deployment, in order, each
# step safe to re-run:
#   1. tofu init, then `tofu plan -target=module.<name> -out=.tfplan`; when
#      the plan has changes, asks (or --yes) and runs `tofu apply .tfplan`.
#      Reads <name>_oauth_kv_id from `tofu output -raw` and writes it over
#      the REPLACE_WITH_TOFU_OUTPUT_<name>_oauth_kv_id placeholder in
#      apps/browser/wrangler.jsonc, only while the placeholder is there (commit
#      that change afterwards). An id already in the file must equal the output.
#   2. CF_OAUTH_CLIENT_ID / CF_OAUTH_CLIENT_SECRET (the Cloudflare OAuth client
#      made in the dashboard, runbook R0): each one the Worker lacks, or both
#      with --rotate-oauth-secret, is put from 1Password through a temporary
#      op run env file
#        CF_OAUTH_CLIENT_ID="$BROWSER_OAUTH_OP_REF/client_id"
#        CF_OAUTH_CLIENT_SECRET="$BROWSER_OAUTH_OP_REF/client_secret"
#      and `op run --env-file=<tmp> -- sh -c 'printf %s "$NAME" | npx
#      wrangler secret put NAME'`; the value never reaches stdout, argv or a
#      file. The temporary file holds only the op:// reference and is removed
#      on exit. The names come from `wrangler secret list`; only its "Worker
#      ... not found" error counts as "every secret is missing" (then
#      `secret put` creates the Worker); any other error aborts.
#   3. COOKIE_ENCRYPTION_KEY, only when missing: `openssl rand -hex 32` piped
#      into `wrangler secret put`.
#   4. deploys: `pnpm deploy:browser:dev` (or `pnpm deploy:browser`); with
#      BROWSER_ACCOUNT_ID set, `npx wrangler deploy [--env dev] --var
#      BROWSER_ACCOUNT_ID:<id>` from apps/browser instead.
#   5. prints the Papers Please steps, which this script never runs.
#
# Deployments: browser-dev (apps/browser, --env dev) is the default; browser
# (prod, top level) runs only with --env-only=browser. Prod stays inert (every
# release refused) until Papers Please prod lists it, an owner decision.
#
# Environment:
#   BROWSER_OAUTH_OP_REF  required on a real run: the 1Password item holding
#                         the OAuth client, as op://<vault>/<item> (no
#                         trailing slash); its fields must be named client_id
#                         and client_secret. Never committed.
#   BROWSER_ACCOUNT_ID    optional: 32 lower-case hex. Only when the owner's
#                         Cloudflare sign-in reaches several accounts (the
#                         sign-in then fails with "the operator must set
#                         BROWSER_ACCOUNT_ID"). Not in wrangler.jsonc, so give
#                         it on every run, or the deploy drops it.
#
# Pre-flights, each aborting with "nothing was deployed": the tools op, npx,
# pnpm, tofu, jq, openssl and node; infra/.env; a local wrangler in
# apps/browser/node_modules/.bin (pnpm install); BROWSER_OAUTH_OP_REF;
# apps/browser/wrangler.jsonc has, for the deployment, APPROVALS (approvals
# or approvals-dev, entrypoint ProviderApi, contract 1) and VAULT (vault or
# vault-dev, entrypoint ConsumerApi, contract 2) with deployment = its name,
# provider "browser" and one tenant (ending in -dev on dev only), and an
# OAUTH_KV id that is the placeholder or 32 hex; then, under op run, the
# Papers Please Workers (approvals-dev and vault-dev, or approvals and vault)
# exist (`npx wrangler deployments list --name <worker>` exits 0).
#
# Credentials come only from `op run --env-file=infra/.env`: the real run
# re-executes this script once under `op run` (CLOUDFLARE_API_TOKEN and the
# TF_VAR_* inputs are injected into that child), and step 2 adds one nested
# op run per secret. Expect a 1Password approval for each. --dry-run never
# calls op, wrangler, tofu, pnpm, npx or openssl: it prints every command and
# changes nothing (it still checks the arguments and reads wrangler.jsonc
# with node, reporting where a real run would abort).
# The alternative for the deploy token is Papers Please's `pp run` (a
# vault:// reference in a .pp.env, one phone approval per run); this script
# uses op run, the house pattern.
#
# Flags verified against wrangler 4.87.0 (`wrangler secret list --help`:
# --format json; `secret put --help`; `deployments list --help`: --name;
# `deploy --help`: --var KEY:VALUE) and OpenTofu (`plan -detailed-exitcode`:
# 0 no changes, 2 changes).
#
# Usage:
#   scripts/upgrade/2026-12-08-browser-provider.sh                       # browser-dev
#   scripts/upgrade/2026-12-08-browser-provider.sh --env-only=browser    # prod only
#   scripts/upgrade/2026-12-08-browser-provider.sh --dry-run [--env-only=…]
#   --env-only=<name>      browser-dev or browser
#   --rotate-oauth-secret  put both OAuth client secrets even when present
#                          (after a client secret rotation in the dashboard)
#   --yes                  answer the tofu apply question yes
#   -h, --help             print this header
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
APP_DIR="$REPO/apps/browser"
RUNBOOK="docs/runbooks/browser-provider-live-check.md"
PP_SCRIPT="scripts/upgrade/2026-11-24-phase-4b-device-dev.sh"

ALL_ENVS=(browser-dev browser)
DRY_RUN=0
ONLY=""
ROTATE=0
YES=0

usage() {
  sed -n '2,/^set -euo pipefail$/p' "$0" | sed -e '$d' -e 's/^# \{0,1\}//'
}

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --env-only=*) ONLY="${arg#--env-only=}" ;;
    --rotate-oauth-secret) ROTATE=1 ;;
    --yes) YES=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $arg (try --help)" >&2; exit 2 ;;
  esac
done

if [ -n "$ONLY" ]; then
  found=0
  for e in "${ALL_ENVS[@]}"; do [ "$e" = "$ONLY" ] && found=1; done
  if [ "$found" -ne 1 ]; then
    echo "--env-only: unknown deployment '$ONLY' (one of: ${ALL_ENVS[*]})" >&2
    exit 2
  fi
  TARGET="$ONLY"
else
  TARGET="browser-dev"
fi

# name → tofu module, output, wrangler env flag, pnpm deploy script, PP Workers
if [ "$TARGET" = "browser-dev" ]; then
  MODULE="browser_dev"; WENV="dev"; DEPLOY="deploy:browser:dev"
  PP_APPROVALS="approvals-dev"; PP_VAULT="vault-dev"
else
  MODULE="browser"; WENV="-"; DEPLOY="deploy:browser"
  PP_APPROVALS="approvals"; PP_VAULT="vault"
fi
KV_OUTPUT="${MODULE}_oauth_kv_id"
KV_PLACEHOLDER="REPLACE_WITH_TOFU_OUTPUT_${KV_OUTPUT}"
ENV_FLAG=()
[ "$WENV" = "-" ] || ENV_FLAG=(--env "$WENV")
ENV_FLAG_TEXT="${ENV_FLAG[*]:-}"

# Inputs, checked on every run (the dry run included).
OP_REF="${BROWSER_OAUTH_OP_REF:-}"
# The re-exec under op run hands the item over as CM_BROWSER_OAUTH_ITEM
# (<vault>/<item>, no op:// prefix): op run resolves every op:// variable in
# its environment and refuses one with no field.
if [ -z "$OP_REF" ] && [ "${CM_BROWSER_PROVIDER_UNDER_OP:-0}" = 1 ] && [ -n "${CM_BROWSER_OAUTH_ITEM:-}" ]; then
  OP_REF="op://$CM_BROWSER_OAUTH_ITEM"
fi
if [ -n "$OP_REF" ] && ! [[ "$OP_REF" =~ ^op://[^/\"\$\\\`]+/[^/\"\$\\\`]+$ ]]; then
  echo "BROWSER_OAUTH_OP_REF: expected op://<vault>/<item> without quotes, \$, backslash, backtick or a trailing slash" >&2
  exit 2
fi
ACCOUNT_ID="${BROWSER_ACCOUNT_ID:-}"
if [ -n "$ACCOUNT_ID" ] && ! [[ "$ACCOUNT_ID" =~ ^[0-9a-f]{32}$ ]]; then
  echo "BROWSER_ACCOUNT_ID: expected 32 lower-case hex" >&2
  exit 2
fi

# The config the pre-flight reads. BROWSER_UPGRADE_WRANGLER_CONFIG points it
# at another file for tests, and only with --dry-run.
CONFIG="$APP_DIR/wrangler.jsonc"
if [ -n "${BROWSER_UPGRADE_WRANGLER_CONFIG:-}" ]; then
  if [ "$DRY_RUN" -ne 1 ]; then
    echo "BROWSER_UPGRADE_WRANGLER_CONFIG is honoured only with --dry-run" >&2
    exit 2
  fi
  CONFIG="$BROWSER_UPGRADE_WRANGLER_CONFIG"
fi

die_pre() {
  echo "pre-flight: $1. Aborting; nothing was deployed." >&2
  exit 1
}

# A pre-flight failure: fatal on a real run, reported on a dry run.
fail_pre() {
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "pre-flight: $1."
    echo "(dry run) a real run would abort here; nothing was deployed."
  else
    die_pre "$1"
  fi
}

# Reads wrangler.jsonc (comments and trailing commas outside strings
# dropped) with node. `check <dev|->` prints one problem per line for that
# deployment's services and OAUTH_KV id; `kvid <dev|->` prints the OAUTH_KV
# id. The program is JavaScript: its ${…} are template literals.
# shellcheck disable=SC2016
CFG_JS='
const fs = require("fs");
const [mode, env, file] = process.argv.slice(1);
const src = fs.readFileSync(file, "utf8");
// Pass 1: drop comments outside strings.
let text = "", i = 0, inStr = false;
while (i < src.length) {
  const c = src[i];
  if (inStr) { text += c; if (c === "\\") { text += src[i + 1] ?? ""; i += 2; continue; } if (c === "\"") inStr = false; i++; continue; }
  if (c === "\"") { inStr = true; text += c; i++; continue; }
  if (c === "/" && src[i + 1] === "/") { while (i < src.length && src[i] !== "\n") i++; continue; }
  if (c === "/" && src[i + 1] === "*") { const e = src.indexOf("*/", i + 2); if (e < 0) throw new Error("unterminated comment"); i = e + 2; continue; }
  text += c; i++;
}
// Pass 2: drop a comma outside strings whose next non-space is } or ].
let out = ""; i = 0; inStr = false;
while (i < text.length) {
  const c = text[i];
  if (inStr) { out += c; if (c === "\\") { out += text[i + 1] ?? ""; i += 2; continue; } if (c === "\"") inStr = false; i++; continue; }
  if (c === "\"") { inStr = true; out += c; i++; continue; }
  if (c === ",") { let j = i + 1; while (/\s/.test(text[j] ?? "")) j++; if (text[j] === "}" || text[j] === "]") { i++; continue; } }
  out += c; i++;
}
const cfg = JSON.parse(out);
const dev = env === "dev";
const sec = dev ? cfg.env?.dev : cfg;
const name = dev ? "browser-dev" : "browser";
const problems = [];
if (typeof sec !== "object" || sec === null) problems.push(`no ${dev ? "env.dev" : "top level"}`);
const kv = (sec?.kv_namespaces ?? []).find((k) => k?.binding === "OAUTH_KV");
if (mode === "kvid") { process.stdout.write(String(kv?.id ?? "")); process.exit(0); }
const placeholder = `REPLACE_WITH_TOFU_OUTPUT_${dev ? "browser_dev" : "browser"}_oauth_kv_id`;
if (!kv) problems.push("no OAUTH_KV namespace");
else if (kv.id !== placeholder && !/^[0-9a-f]{32}$/.test(String(kv.id))) problems.push(`OAUTH_KV id is neither ${placeholder} nor 32 hex`);
const services = Array.isArray(sec?.services) ? sec.services : [];
const want = [
  ["APPROVALS", dev ? "approvals-dev" : "approvals", "ProviderApi", 1],
  ["VAULT", dev ? "vault-dev" : "vault", "ConsumerApi", 2],
];
const tenants = new Set();
for (const [binding, service, entrypoint, contract] of want) {
  const s = services.filter((x) => x?.binding === binding);
  if (s.length !== 1) { problems.push(`${s.length} ${binding} services (want 1)`); continue; }
  const b = s[0], p = b.props ?? {};
  if (b.service !== service) problems.push(`${binding} service is not ${service}`);
  if (b.entrypoint !== entrypoint) problems.push(`${binding} entrypoint is not ${entrypoint}`);
  if (p.contract !== contract) problems.push(`${binding} props.contract is not ${contract}`);
  if (p.deployment !== name) problems.push(`${binding} props.deployment is not ${name}`);
  if (p.provider !== "browser") problems.push(`${binding} props.provider is not browser`);
  if (typeof p.tenant !== "string" || p.tenant === "") problems.push(`${binding} props.tenant is missing`);
  else {
    tenants.add(p.tenant);
    if (dev !== p.tenant.endsWith("-dev")) problems.push(`${binding} props.tenant ${dev ? "must" : "must not"} end in -dev`);
  }
  const keys = Object.keys(p).sort().join(",");
  if (keys !== "contract,deployment,provider,tenant") problems.push(`${binding} props has other keys than contract, deployment, provider, tenant`);
}
if (tenants.size > 1) problems.push("APPROVALS and VAULT name different tenants");
process.stdout.write(problems.join("\n"));
'

cfg_read() { node -e "$CFG_JS" "$@"; }

# --- pre-flights, before anything remote ------------------------------------

if [ ! -f "$CONFIG" ]; then
  fail_pre "$CONFIG is missing (apps/browser is not on this branch yet?)"
elif ! command -v node >/dev/null 2>&1; then
  fail_pre "'node' is not on PATH (it reads wrangler.jsonc)"
else
  if ! problems="$(cfg_read check "$WENV" "$CONFIG" 2>/dev/null)"; then
    fail_pre "cannot parse $CONFIG"
  elif [ -n "$problems" ]; then
    fail_pre "wrangler.jsonc is not ready for $TARGET: $(printf '%s' "$problems" | paste -sd ';' - | sed 's/;/; /g')"
  else
    echo "pre-flight: wrangler.jsonc has APPROVALS and VAULT for $TARGET; the OAUTH_KV id is set or the placeholder."
  fi
fi

UNDER_OP="${CM_BROWSER_PROVIDER_UNDER_OP:-0}"
if [ "$DRY_RUN" -eq 0 ] && [ "$UNDER_OP" != "1" ]; then
  for tool in op npx pnpm tofu jq openssl node; do
    command -v "$tool" >/dev/null 2>&1 || die_pre "'$tool' is not on PATH"
  done
  [ -f "$REPO/infra/.env" ] || die_pre "$REPO/infra/.env (the op run env file) is missing"
  [ -x "$APP_DIR/node_modules/.bin/wrangler" ] || die_pre "apps/browser has no local wrangler (run pnpm install at the repo root first)"
  [ -n "$OP_REF" ] || die_pre "BROWSER_OAUTH_OP_REF is not set (op://<vault>/<item> of the OAuth client, runbook R0)"
  if [ "$YES" -ne 1 ] && [ ! -t 0 ]; then
    die_pre "stdin is not a terminal, so the tofu apply question cannot be asked; pass --yes"
  fi
  # One op run for the whole upgrade: re-execute this script under it.
  echo "+ op run --env-file=$REPO/infra/.env -- $0 $*"
  # BROWSER_OAUTH_OP_REF is unset for op run and passed without op:// (above).
  exec env -u BROWSER_OAUTH_OP_REF CM_BROWSER_OAUTH_ITEM="${OP_REF#op://}" \
    op run --env-file="$REPO/infra/.env" -- env CM_BROWSER_PROVIDER_UNDER_OP=1 "$0" "$@"
fi

# Print the command (shell-quoted) and run it unless --dry-run.
run() {
  printf '+'; printf ' %q' "$@"; printf '\n'
  [ "$DRY_RUN" -eq 1 ] || "$@"
}

# Print `sh -c '<script>'` as written and run it unless --dry-run. The script
# holds no single quote; any secret it reads is expanded by the inner sh only.
run_sh() {
  printf "+ sh -c '%s'\n" "$1"
  [ "$DRY_RUN" -eq 1 ] || sh -c "$1"
}

TMP="$(mktemp -d)"
TFPLAN="$REPO/infra/.tfplan"
if [ "$DRY_RUN" -eq 1 ]; then
  trap 'rm -rf "$TMP"' EXIT
else
  trap 'rm -rf "$TMP"; rm -f "$TFPLAN"' EXIT
fi

if [ "$DRY_RUN" -eq 1 ]; then
  echo "dry run: the real run executes everything below inside one"
  echo "+ op run --env-file=$REPO/infra/.env -- $0 <same arguments>"
fi

# Pre-flight under op run: the Papers Please Workers the bindings name exist.
echo
echo "=== $TARGET: pre-flight: Papers Please Workers $PP_APPROVALS and $PP_VAULT exist ==="
run cd "$APP_DIR"
for w in "$PP_APPROVALS" "$PP_VAULT"; do
  if [ "$DRY_RUN" -eq 1 ]; then
    run npx wrangler deployments list --name "$w"
  else
    printf '+ npx wrangler deployments list --name %q > /dev/null\n' "$w"
    npx wrangler deployments list --name "$w" >/dev/null 2>&1 \
      || die_pre "the Papers Please Worker $w is missing or unreachable (deploy it first: runbook R2)"
  fi
done

echo
echo "=== $TARGET: 1. tofu: module.$MODULE (OAUTH_KV, Access app), then the KV id into wrangler.jsonc ==="
run tofu -chdir="$REPO/infra" init -input=false
if [ "$DRY_RUN" -eq 1 ]; then
  run tofu -chdir="$REPO/infra" plan "-target=module.$MODULE" -out=.tfplan -input=false -detailed-exitcode
  echo "  only when the plan has changes, after a y/N question (or --yes):"
  run tofu -chdir="$REPO/infra" apply -input=false .tfplan
  run tofu -chdir="$REPO/infra" output -raw "$KV_OUTPUT"
  echo "  then the id goes over $KV_PLACEHOLDER in apps/browser/wrangler.jsonc, only while the placeholder is there"
else
  set +e
  run tofu -chdir="$REPO/infra" plan "-target=module.$MODULE" -out=.tfplan -input=false -detailed-exitcode
  rc=$?
  set -e
  case "$rc" in
    0) echo "  no changes; nothing to apply." ;;
    2)
      if [ "$YES" -ne 1 ]; then
        read -r -p "apply this plan for module.$MODULE? [y/N] " answer
        case "$answer" in y|Y|yes) ;; *) echo "declined; nothing was applied or deployed." >&2; exit 1 ;; esac
      fi
      run tofu -chdir="$REPO/infra" apply -input=false .tfplan
      ;;
    *) die_pre "tofu plan failed (exit $rc)" ;;
  esac
  printf '+ tofu -chdir=%q output -raw %q\n' "$REPO/infra" "$KV_OUTPUT"
  kv_id="$(tofu -chdir="$REPO/infra" output -raw "$KV_OUTPUT")"
  [[ "$kv_id" =~ ^[0-9a-f]{32}$ ]] || { echo "tofu output $KV_OUTPUT is not 32 hex; nothing was deployed." >&2; exit 1; }
  current="$(cfg_read kvid "$WENV" "$CONFIG")"
  if [ "$current" = "$KV_PLACEHOLDER" ]; then
    count="$(grep -cF "$KV_PLACEHOLDER" "$CONFIG" || true)"
    [ "$count" = "1" ] || { echo "$CONFIG holds $KV_PLACEHOLDER $count times (want 1); nothing was deployed." >&2; exit 1; }
    node -e '
      const fs = require("fs");
      const [file, from, to] = process.argv.slice(1);
      fs.writeFileSync(file, fs.readFileSync(file, "utf8").replace(from, to));
    ' "$CONFIG" "$KV_PLACEHOLDER" "$kv_id"
    echo "  wrote $KV_OUTPUT into apps/browser/wrangler.jsonc; commit that change."
  elif [ "$current" = "$kv_id" ]; then
    echo "  apps/browser/wrangler.jsonc already has $KV_OUTPUT."
  else
    echo "apps/browser/wrangler.jsonc has another OAUTH_KV id than tofu output $KV_OUTPUT; fix one of them. Nothing was deployed." >&2
    exit 1
  fi
fi

echo
echo "=== $TARGET: 2. OAuth client secrets CF_OAUTH_CLIENT_ID and CF_OAUTH_CLIENT_SECRET ==="
run cd "$APP_DIR"
SECRET_NAMES=""
# wrangler 4.87.0 answers a missing Worker with
#   Worker "<name>" (env: <env>) not found. ... If this is a new Worker, run
#   `wrangler deploy` first to create it.
# Only that counts as "every secret is missing"; any other failure aborts.
NOT_FOUND_HINT="If this is a new Worker, run"
if [ "$DRY_RUN" -eq 1 ]; then
  run npx wrangler secret list ${ENV_FLAG[@]+"${ENV_FLAG[@]}"} --format json
  echo "  (a \"Worker ... not found\" answer means $TARGET does not exist yet: every secret is"
  echo "  missing and the first secret put creates it; any other error aborts, nothing deployed)"
else
  printf '+'; printf ' %q' npx wrangler secret list ${ENV_FLAG[@]+"${ENV_FLAG[@]}"} --format json; printf ' > %q 2> %q\n' "$TMP/secrets.out" "$TMP/secrets.err"
  if npx wrangler secret list ${ENV_FLAG[@]+"${ENV_FLAG[@]}"} --format json >"$TMP/secrets.out" 2>"$TMP/secrets.err"; then
    # Names only: wrangler secret list never prints values.
    SECRET_NAMES="$(sed -n '/^[[:space:]]*\[/,$p' "$TMP/secrets.out" | jq -r 'if type == "array" then .[].name else error("not a list") end')" \
      || { echo "cannot parse the secret list of $TARGET; nothing was deployed." >&2; exit 1; }
  elif grep -qF "Worker \"$TARGET\"" "$TMP/secrets.out" "$TMP/secrets.err" \
    && grep -qF "$NOT_FOUND_HINT" "$TMP/secrets.out" "$TMP/secrets.err"; then
    echo "  $TARGET does not exist yet; every secret is missing (secret put creates it)."
  else
    cat "$TMP/secrets.err" >&2
    echo "cannot read the secret list of $TARGET; nothing was deployed." >&2
    exit 1
  fi
fi

has_secret() {
  case "
$SECRET_NAMES
" in *"
$1
"*) return 0 ;; esac
  return 1
}

put_from_op() { # secret name, 1Password field
  local name="$1" field="$2" file="$TMP/$1.env" ref_shown
  ref_shown="${OP_REF:-<BROWSER_OAUTH_OP_REF>}"
  echo "  env file $file: $name=\"$ref_shown/$field\""
  [ "$DRY_RUN" -eq 1 ] || printf '%s="%s/%s"\n' "$name" "$OP_REF" "$field" >"$file"
  local inner="printf %s \"\$$name\" | npx wrangler secret put $name${ENV_FLAG_TEXT:+ $ENV_FLAG_TEXT}"
  printf "+ op run --env-file=%s -- sh -c '%s'\n" "$file" "$inner"
  [ "$DRY_RUN" -eq 1 ] || op run --env-file="$file" -- sh -c "$inner"
  [ "$DRY_RUN" -eq 1 ] || rm -f "$file"
}

if [ "$ROTATE" -eq 1 ]; then
  echo "  --rotate-oauth-secret: putting CF_OAUTH_CLIENT_ID and CF_OAUTH_CLIENT_SECRET whether present or not."
fi
for pair in CF_OAUTH_CLIENT_ID:client_id CF_OAUTH_CLIENT_SECRET:client_secret; do
  name="${pair%%:*}"; field="${pair#*:}"
  if [ "$DRY_RUN" -eq 1 ] || [ "$ROTATE" -eq 1 ] || ! has_secret "$name"; then
    [ "$DRY_RUN" -eq 1 ] && [ "$ROTATE" -ne 1 ] && echo "  when $name is missing:"
    put_from_op "$name" "$field"
  else
    echo "  $name is set; kept (--rotate-oauth-secret replaces it)."
  fi
done

echo
echo "=== $TARGET: 3. COOKIE_ENCRYPTION_KEY, only when missing ==="
if [ "$DRY_RUN" -eq 1 ] || ! has_secret COOKIE_ENCRYPTION_KEY; then
  [ "$DRY_RUN" -eq 1 ] && echo "  when COOKIE_ENCRYPTION_KEY is missing:"
  run_sh 'openssl rand -hex 32 | tr -d "\n" | npx wrangler secret put COOKIE_ENCRYPTION_KEY'"${ENV_FLAG_TEXT:+ $ENV_FLAG_TEXT}"
else
  echo "  COOKIE_ENCRYPTION_KEY is set; kept."
fi

echo
echo "=== $TARGET: 4. deploy ==="
if [ -n "$ACCOUNT_ID" ]; then
  run cd "$APP_DIR"
  run npx wrangler deploy ${ENV_FLAG[@]+"${ENV_FLAG[@]}"} --var "BROWSER_ACCOUNT_ID:$ACCOUNT_ID"
else
  echo "  note: this deploy sets no BROWSER_ACCOUNT_ID. If the Worker needs one (sign-in fails with CF_MANY_ACCOUNTS), a deploy without it removes it: re-run with BROWSER_ACCOUNT_ID set."
  run cd "$REPO"
  run pnpm "$DEPLOY"
fi

echo
echo "=== $TARGET: 5. Papers Please (not run here) ==="
if [ "$TARGET" = "browser-dev" ]; then
  cat <<EOF
  In the Papers Please checkout, with feat/browser-consumer-dev merged or checked
  out, from a plain shell (not under op run; the script runs its own), using
  $PP_SCRIPT:
    a. before the first sign-in (runbook R2; already done if you followed runbook R2):
       approvals-dev's PROVIDERS and vault-dev's CONSUMERS gain browser-dev;
       vault-dev's SCOPES drop the browser-dev scope while
       BROWSER_DEV_PRINCIPAL is unset (--step=approvals does not read
       APPROVER_REF; --step=vault needs it):
         $PP_SCRIPT --step=approvals
         APPROVER_REF=<owner's vault pin> $PP_SCRIPT --step=vault
    b. after the first sign-in (runbook R5): take principalId from the first
       AUDIT line of \`npx wrangler tail browser-dev\`, then
         APPROVER_REF=<owner's vault pin> BROWSER_DEV_PRINCIPAL=<principalId> $PP_SCRIPT --step=vault
  Then the live ladder: $RUNBOOK.
EOF
else
  cat <<EOF
  Prod stays inert: every release is refused until Papers Please prod lists
  browser in approvals' PROVIDERS and vault's CONSUMERS and SCOPES (an owner
  decision: which vault, then a config change in Papers Please). Release the
  provider publicly only after the live check ($RUNBOOK) passes.
EOF
fi

echo
if [ "$DRY_RUN" -eq 1 ]; then
  echo "dry run: nothing was executed."
else
  echo "done: $TARGET provisioned and deployed. Commit apps/browser/wrangler.jsonc if step 1 wrote the KV id."
fi
