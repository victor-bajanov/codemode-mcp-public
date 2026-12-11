# browser

Cloudflare Worker exposing a Cloudflare Browser Run browser to Claude through
the shared Code Mode MCP scaffold. The model drives the browser with raw Chrome
DevTools Protocol commands (`POST /cdp/<Domain.method>`) through the ordinary
permission surface; the browser runs in the signed-in user's own Cloudflare
account, under their own OAuth grant. Stored sign-in credentials can be
released into the browser from a Papers Please vault, each release approved by
the owner on their phone; the values never reach the model.

The provider itself is `packages/providers/browser`; this app is only
`setupProvider(browserProvider)` plus the Worker config.

## Deployments

| Deployment    | wrangler env | Papers Please Workers         |
|---------------|--------------|-------------------------------|
| `browser-dev` | `--env dev`  | `approvals-dev`, `vault-dev`  |
| `browser`     | top level    | `approvals`, `vault`          |

Both are workers.dev only. `wrangler.jsonc` binds `APPROVALS` (entrypoint
`ProviderApi`, contract 1) and `VAULT` (entrypoint `ConsumerApi`, contract 2)
in each; `services` is not inherited by wrangler environments, so each
environment carries its own pair. The props' `deployment` must equal that
environment's `DEPLOYMENT_NAME`, and both bindings name the same tenant (ending
in `-dev` on dev only). `src/__tests__/approvals-binding.test.ts` checks all of
it with `serviceBindingProblems`.

The prod deployment stays inert until Papers Please prod lists `browser`
(approvals `PROVIDERS`, vault `CONSUMERS` and `SCOPES`): every gated call and
every release is refused until then.

## Setup

Everything runs through the upgrade script:

```
scripts/upgrade/2026-12-08-browser-provider.sh --dry-run    # print every step
scripts/upgrade/2026-12-08-browser-provider.sh              # browser-dev
scripts/upgrade/2026-12-08-browser-provider.sh --env-only=browser
```

It creates the `OAUTH_KV` namespace and the Access app on `/authorize` with
tofu (`module.browser_dev` / `module.browser` in `infra/`), writes the KV id
over the `REPLACE_WITH_TOFU_OUTPUT_<module>_oauth_kv_id` placeholder, puts the
secrets and deploys. `--help` prints the full contract.

1. **Cloudflare OAuth client** (dashboard, Manage Account → OAuth clients):
   private, response type `code`, grant types `authorization_code` and
   `refresh_token`, token auth method `client_secret_post`, redirect URL
   `https://browser-dev.<subdomain>.workers.dev/callback`. Scopes: see
   `packages/providers/browser/src/oauth.ts` → `browserOAuth.scopes`.
2. **Secrets** (the upgrade script puts them; never in `wrangler.jsonc`):
   - `CF_OAUTH_CLIENT_ID`, `CF_OAUTH_CLIENT_SECRET`: the OAuth client. The
     names avoid `CLOUDFLARE_*`, which Wrangler reads from the environment.
   - `COOKIE_ENCRYPTION_KEY`.
3. **`BROWSER_ACCOUNT_ID`** (optional var): when the signing-in user reaches
   several Cloudflare accounts, sign-in fails with "the operator must set
   BROWSER_ACCOUNT_ID on this deployment". Set it at deploy time with
   `--var BROWSER_ACCOUNT_ID:<32 hex>` (the upgrade script does this when the
   variable is set in its environment). It is never committed. Set it on any
   deployment other people can reach. Changing it later does not change grants
   already issued: the transport refuses them, so revoke them and sign in
   again.

## Connect

Add the MCP server `https://browser-dev.<subdomain>.workers.dev/mcp`. The first
`/authorize` passes Cloudflare Access, then the Worker's consent page, then
the Cloudflare sign-in.
