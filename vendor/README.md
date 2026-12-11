# vendor/

## `victor-bajanov-contract-0.5.0.tgz`

The Papers Please contract, `@victor-bajanov/contract` 0.5.0 (Apache-2.0),
packed as an npm tarball. The scaffold depends on it under the alias
`@papers-please/contract`:

```json
"@papers-please/contract": "file:../../vendor/victor-bajanov-contract-0.5.0.tgz"
```

in `packages/scaffold/package.json`. pnpm links it as
`node_modules/@papers-please/contract`; code imports it by that name only. Only
`packages/scaffold/src/` imports it; apps and providers reach it through
`@local/scaffold`.

| | |
|---|---|
| Source | Papers Please commit `94d03870756fb79c91ee7c8985b5fb97971fcd97` (`main`, PR #43); the last commit touching `packages/contract` at that point is `d03cd2b94fe96e615314102da3b936732c46b4aa` |
| Built with | `scripts/release/publish-contract.sh --dry-run --no-npm` (Papers Please repository), run in a fresh local `git clone` checked out detached at `94d0387` after `pnpm install --frozen-lockfile`; no token, nothing published. Two consecutive builds gave the same bytes |
| sha256 | `a71253417d1238faaeb1972c2aec706d411b61e6c31371661f1a5c283b325021` |
| Vendored | 2026-12-08, replacing 0.1.0 (sha256 `be708b36…2c35`, built at `012d739`) |
| Pin test | `packages/scaffold/src/approval/__tests__/contract-pin.test.ts` |

0.1.0 to 0.5.0 is additive: the approval modules (`provider`, `limits`,
`display`, `decision`, `identity`, `vault-provider`, `approval-ref`) are
unchanged, and 0.5.0 adds the vault release contract (`vault`, `host`,
`item-group`, `pp/*`; `VAULT_CONTRACT` 2, `RELEASE_FEATURE` `"release"`).

The contract is frozen. **Never edit, repack or patch this file.** If the
scaffold needs a contract change, the change is made in Papers Please and a new
version is vendored (procedure b). The pin test checks the sha256, the
scaffold's dependency specifier and the constants the approval gate and the
secrets package rely on (`APPROVAL_CONTRACT`, `LIMITS.action`,
`LIMITS.sessionRefHex`, `VAULT_CONTRACT`, `RELEASE_FEATURE`), so a silent swap
fails CI until this README and the pin are updated together.

No build in this repository installs from GitHub Packages; the tarball is the
only source.

## Swap procedures (owner)

### (a) Verify against the GitHub Packages release

Once 0.5.0 is published to GitHub Packages, in a scratch directory outside this
repository:

```sh
gh auth refresh -h github.com -s read:packages
cat > .npmrc <<EOF
@victor-bajanov:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=$(gh auth token)
EOF
npm pack @victor-bajanov/contract@0.5.0
shasum -a 256 victor-bajanov-contract-0.5.0.tgz
rm .npmrc
```

- Equal to the sha256 above: record the verification date here.
- Different: replace the file in `vendor/`, run `pnpm install`, update the
  sha256 in the pin test and in this README, and run the gates.

Verified against GitHub Packages: not yet.

### (b) New contract version

1. Add the new tarball under its own name (`victor-bajanov-contract-<version>.tgz`).
2. Update the specifier filename in `packages/scaffold/package.json`.
3. Update the pin test (sha256, constants) and this README (version, source
   commit, sha256).
4. Delete the old tarball.
5. `pnpm install`, then run the gates.

`props.contract` stays `APPROVAL_CONTRACT` (imported, never a literal).

### (c) Public npm

When the contract is on the public npm registry:

1. Set the specifier to the exact version: `"@papers-please/contract": "npm:@victor-bajanov/contract@<exact version>"`
   or, if published as `@papers-please/contract`, `"<exact version>"`. The
   import name stays `@papers-please/contract`.
2. Delete `vendor/`, its `vendor` line in `scripts/release/lib/allowlist.txt`,
   the release fixture's `tests/release/fixture/vendor/` and the `vendor/` check in
   `tests/release/01-allowlist-denylist.test.sh`.
3. Drop the sha256 check from the pin test (keep the constant checks).
4. `pnpm install`, then run the gates.
