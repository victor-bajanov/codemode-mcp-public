#!/usr/bin/env bash
set -euo pipefail

# Creates (or updates in place) a single scoped Cloudflare API token for the
# codemode-mcp project. The token is used by BOTH:
#
#   * wrangler deploy / wrangler secret put  (apps/*/wrangler.jsonc)
#   * tofu apply                              (infra/main.tf — KV namespaces +
#                                              Zero Trust Access apps/policies)
#
# Both read it from the CLOUDFLARE_API_TOKEN env var (see infra/main.tf and
# wrangler's standard auth). We no longer use the Global API Key.
#
# Auth: this script authenticates with a *single-use creation token* you mint
# by hand, NOT the global key. That creation token only needs:
#       User > API Tokens > Edit
# (it can be deleted immediately after this script succeeds.)
#
# Usage:
#   export CF_CREATE_TOKEN='<single-use token with User API Tokens: Edit>'
#   ./infra/create-api-token.sh
#   # Optical hosted trial: also grant custom-domain permissions on its zone.
#   CF_TRIAL_ZONE_ID='<trial zone id>' ./infra/create-api-token.sh
#
# Account id is not a secret — hardcoded below. No zone-scoped permissions by
# default: codemode-mcp deploys to *.workers.dev, with no WAF / DNS records
# owned by tofu. The one exception is apps/optical's `trial` env, served on a
# custom domain: set CF_TRIAL_ZONE_ID to that zone's id to add a second,
# zone-scoped policy (Workers Routes + DNS, since a custom domain creates its
# DNS record). Unset, the token is exactly as before. The script PUTs the
# token's FULL policy set, so EVERY re-run must pass CF_TRIAL_ZONE_ID again:
# a run without it drops the trial zone grant, and the next trial deploy fails
# to attach the custom domain.
#
# CF_ROUTE_ZONE_IDS (space-separated zone ids) adds Workers Routes Read/Write,
# and nothing else, on each zone: for a Worker that `wrangler deploy` attaches
# to a zone route (e.g. papers-please's vault-dev `.../device/v1/release`).
#
# Updating the token in place refuses to drop a zone grant the token has today
# (it names the zones to pass again); CF_ALLOW_DROP_ZONES=1 drops them on
# purpose. No user-scoped permissions either; wrangler's
# /memberships preflight is skipped by setting CLOUDFLARE_ACCOUNT_ID in
# infra/.env, which lets wrangler go straight to the account-scoped endpoint.
CF_ACCOUNT_ID="REPLACE_WITH_YOUR_CLOUDFLARE_ACCOUNT_ID"
TOKEN_NAME="codemode-mcp-deploy"
CF_TRIAL_ZONE_ID="${CF_TRIAL_ZONE_ID:-}"

: "${CF_CREATE_TOKEN:?Set CF_CREATE_TOKEN to a single-use token with 'User > API Tokens > Edit'}"

if [ -n "$CF_TRIAL_ZONE_ID" ] && ! [[ "$CF_TRIAL_ZONE_ID" =~ ^[0-9a-f]{32}$ ]]; then
  echo "CF_TRIAL_ZONE_ID must be a 32-char hex zone id (got '${CF_TRIAL_ZONE_ID}')" >&2
  exit 1
fi

CF_ROUTE_ZONE_IDS="${CF_ROUTE_ZONE_IDS:-}"
read -r -a ROUTE_ZONES <<< "$CF_ROUTE_ZONE_IDS"
for z in ${ROUTE_ZONES[@]+"${ROUTE_ZONES[@]}"}; do
  if ! [[ "$z" =~ ^[0-9a-f]{32}$ ]]; then
    echo "CF_ROUTE_ZONE_IDS must be space-separated 32-char hex zone ids (got '${z}')" >&2
    exit 1
  fi
done

API="https://api.cloudflare.com/client/v4"
AUTH=(-H "Authorization: Bearer ${CF_CREATE_TOKEN}")

echo "Fetching permission groups..."
RAW=$(curl -sf "${AUTH[@]}" "${API}/user/tokens/permission_groups")

# Exact permissions needed, with explicit scope.
# Format: "scope|name" where scope is "account" or "zone".
WANTED=(
  # --- wrangler deploy + wrangler secret put: worker code + secret store ---
  "account|Workers Scripts Read"
  "account|Workers Scripts Write"

  # --- KV namespace creation (tofu) + KV reads/writes from the worker runtime ---
  "account|Workers KV Storage Read"
  "account|Workers KV Storage Write"

  # --- staging resources for bootstrap scripts: `wrangler d1 create` /
  #     `d1 migrations apply --remote` and `wrangler r2 bucket create` ---
  "account|D1 Read"
  "account|D1 Write"
  "account|Workers R2 Storage Read"
  "account|Workers R2 Storage Write"

  # --- tofu: Zero Trust Access apps + policies (and identity reads for allowed_idps) ---
  "account|Access: Apps and Policies Read"
  "account|Access: Apps and Policies Write"
  "account|Access: Organizations, Identity Providers, and Groups Read"

  # --- wrangler deploy of a Worker with `containers`: pushes the image to the
  #     account registry and creates/updates the container application
  #     (papers-please's vault runs 1Password Connect as a Container).
  #     The API names these "Workers Containers", not the docs' "Containers".
  #     Not "Cloudchamber" (Containers' older internal name): a deploy calls
  #     only /containers/* (papers-please spike A7, PR #19). ---
  "account|Workers Containers Read"
  "account|Workers Containers Write"
)

# --- CF_TRIAL_ZONE_ID only: the optical trial env's custom domain. Workers
#     Routes attaches the domain; DNS lets wrangler create its record. ---
if [ -n "$CF_TRIAL_ZONE_ID" ]; then
  WANTED+=(
    "zone|Workers Routes Read"
    "zone|Workers Routes Write"
    "zone|DNS Read"
    "zone|DNS Write"
  )
fi

# Look up each permission by exact name + scope.
ACCOUNT_PG_JSON=""
ZONE_PG_JSON=""
MISSING=()

for entry in "${WANTED[@]}"; do
  want_scope="${entry%%|*}"
  want_name="${entry#*|}"

  if [ "$want_scope" = "account" ]; then
    scope_match="com.cloudflare.api.account"
  else
    scope_match="com.cloudflare.api.account.zone"
  fi

  id=$(echo "$RAW" | jq -r --arg name "$want_name" --arg scope "$scope_match" '
    .result[] | select(.name == $name and ((.scopes // [])[0] == $scope)) | .id
  ')

  if [ -z "$id" ]; then
    MISSING+=("${want_scope}|${want_name}")
    continue
  fi

  pg="{\"id\":\"${id}\"}"
  if [ "$want_scope" = "account" ]; then
    [ -n "$ACCOUNT_PG_JSON" ] && ACCOUNT_PG_JSON+=","
    ACCOUNT_PG_JSON+="$pg"
  else
    [ -n "$ZONE_PG_JSON" ] && ZONE_PG_JSON+=","
    ZONE_PG_JSON+="$pg"
  fi

  printf "  %-55s [%s]\n" "$want_name" "$want_scope"
done

if [ ${#MISSING[@]} -gt 0 ]; then
  echo ""
  echo "Missing permissions:"
  for m in "${MISSING[@]}"; do
    echo "  - ${m#*|} (${m%%|*})"
  done
  echo ""
  echo "Available permission groups matching Workers/KV/Access/DNS:"
  echo "$RAW" | jq -r '
    .result[] | select(.name | test("Workers Script|Workers Route|Workers KV|Access|DNS"; "i"))
    | "  \(.id)  \(.name)  \((.scopes // []) | join(", "))"
  '
  echo ""
  echo "Update WANTED in this script to match the above, then rerun."
  exit 1
fi

POLICIES="[{
  \"effect\": \"allow\",
  \"resources\": {\"com.cloudflare.api.account.${CF_ACCOUNT_ID}\": \"*\"},
  \"permission_groups\": [${ACCOUNT_PG_JSON}]
}"

if [ -n "$ZONE_PG_JSON" ]; then
  POLICIES+=",{
  \"effect\": \"allow\",
  \"resources\": {\"com.cloudflare.api.account.zone.${CF_TRIAL_ZONE_ID}\": \"*\"},
  \"permission_groups\": [${ZONE_PG_JSON}]
}"
fi

# --- CF_ROUTE_ZONE_IDS: Workers Routes only, on each listed zone. ---
if [ ${#ROUTE_ZONES[@]} -gt 0 ]; then
  ROUTE_PG_JSON=$(echo "$RAW" | jq -c '[.result[]
    | select((.name == "Workers Routes Read" or .name == "Workers Routes Write")
             and ((.scopes // [])[0] == "com.cloudflare.api.account.zone"))
    | {id: .id}]')
  if [ "$(echo "$ROUTE_PG_JSON" | jq length)" != 2 ]; then
    echo "Could not find the zone 'Workers Routes Read' and 'Workers Routes Write' permission groups." >&2
    exit 1
  fi
  ROUTE_RES_JSON=$(printf '%s\n' "${ROUTE_ZONES[@]}" \
    | jq -R . | jq -sc 'map({key: ("com.cloudflare.api.account.zone." + .), value: "*"}) | from_entries')
  POLICIES+=",{
  \"effect\": \"allow\",
  \"resources\": ${ROUTE_RES_JSON},
  \"permission_groups\": ${ROUTE_PG_JSON}
}"
fi

POLICIES+="]"

echo ""
echo "Token policies:"
printf '{"name":"%s","policies":%s}' "$TOKEN_NAME" "$POLICIES" \
  | jq '.policies[] | {resources: (.resources | keys), permissions: [.permission_groups[].id[:8]]}' 2>/dev/null || true

# Idempotent: update an existing token of the same name in place, else create.
echo ""
echo "Checking for existing '${TOKEN_NAME}' token..."
EXISTING=$(curl -sf "${AUTH[@]}" "${API}/user/tokens" \
  | jq -r --arg name "$TOKEN_NAME" '.result[] | select(.name == $name) | .id')

if [ -n "$EXISTING" ]; then
  TOKEN_ID="$EXISTING"
  echo "Found existing token: ${TOKEN_ID} — updating permissions..."

  # The PUT replaces the token's whole policy set: refuse to drop a zone it
  # grants today unless CF_ALLOW_DROP_ZONES=1.
  zones_in() { jq -r '.[]?.resources // {} | keys[] | select(startswith("com.cloudflare.api.account.zone.")) | sub("com.cloudflare.api.account.zone."; "")' | sort -u; }
  CURRENT_POLICIES=$(curl -sf "${AUTH[@]}" "${API}/user/tokens/${TOKEN_ID}" | jq -c '.result.policies // []')
  DROPPED=$(comm -23 <(echo "$CURRENT_POLICIES" | zones_in) <(echo "$POLICIES" | zones_in))
  if [ -n "$DROPPED" ] && [ "${CF_ALLOW_DROP_ZONES:-}" != "1" ]; then
    echo "" >&2
    echo "Refusing: this update would drop the token's grant on zone(s):" >&2
    while read -r z; do echo "  $z"; done <<< "$DROPPED" >&2
    echo "Pass each again (CF_TRIAL_ZONE_ID or CF_ROUTE_ZONE_IDS), or set CF_ALLOW_DROP_ZONES=1 to drop them." >&2
    exit 1
  fi

  UPDATE_PAYLOAD=$(printf '{"name":"%s","policies":%s,"status":"active"}' "$TOKEN_NAME" "$POLICIES")

  RESPONSE=$(curl -sf "${AUTH[@]}" \
    -H "Content-Type: application/json" \
    -X PUT "${API}/user/tokens/${TOKEN_ID}" \
    -d "${UPDATE_PAYLOAD}")

  SUCCESS=$(echo "$RESPONSE" | jq -r '.success')
  if [ "$SUCCESS" != "true" ]; then
    echo "Failed to update token:"
    echo "$RESPONSE" | jq '.errors'
    exit 1
  fi

  echo "Token updated successfully!"
  echo ""
  echo "  Token ID: ${TOKEN_ID}"
  echo ""
  echo "The token value is unchanged. If you need a new value, roll it in the dashboard."
else
  echo "No existing token found — creating new one..."

  PAYLOAD=$(printf '{"name":"%s","policies":%s}' "$TOKEN_NAME" "$POLICIES")

  RESPONSE=$(curl -sf "${AUTH[@]}" \
    -H "Content-Type: application/json" \
    -X POST "${API}/user/tokens" \
    -d "${PAYLOAD}")

  SUCCESS=$(echo "$RESPONSE" | jq -r '.success')
  if [ "$SUCCESS" != "true" ]; then
    echo "Failed to create token:"
    echo "$RESPONSE" | jq '.errors'
    exit 1
  fi

  TOKEN=$(echo "$RESPONSE" | jq -r '.result.value')
  TOKEN_ID=$(echo "$RESPONSE" | jq -r '.result.id')

  echo "Token created successfully!"
  echo ""
  echo "  Token ID: ${TOKEN_ID}"
  echo "  Value:    ${TOKEN}"
  echo ""
  echo "Store this value securely — it won't be shown again."
fi

echo ""
echo "Next steps:"
echo "  1. Store the token value in 1Password (e.g. item 'Codemode MCP Cloudflare Token', field 'credential')."
echo "  2. Point infra/.env at it (replacing the old Global API Key lines):"
echo "       CLOUDFLARE_API_TOKEN=op://YourVault/<item>/credential"
echo "       CLOUDFLARE_ACCOUNT_ID=op://YourVault/<item>/credential"
echo "     (the explicit account id lets wrangler skip its /memberships preflight,"
echo "      which would otherwise need a user-scoped permission this token doesn't have.)"
echo "  3. Tofu (reads CLOUDFLARE_API_TOKEN automatically):"
echo "       op run --env-file=infra/.env -- tofu -chdir=infra plan"
echo "  4. Wrangler deploys (same env file — scripts/bootstrap-optical.sh wraps these):"
echo "       op run --env-file=infra/.env -- pnpm run deploy:optical:dev"
echo ""
echo "  Then delete the single-use CF_CREATE_TOKEN you used to run this script."
