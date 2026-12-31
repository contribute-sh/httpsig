# httpsig

`httpsig` is a zero-dependency Go 1.24 CLI and library implementing the modern IETF HTTP Message Signatures stack:

- **RFC 9651**: Structured Field Values for HTTP (`pkg/sfv`) with panic-free typed parameter accessors hardened against CVE-2026-73859 class type confusion.
- **RFC 9530**: Digest Fields (`pkg/digest`: `Content-Digest`, `Repr-Digest`, `Want-Content-Digest`, `Want-Repr-Digest`).
- **RFC 9421**: HTTP Message Signatures (`pkg/sigbase`, `pkg/crypto`) covering all 9 derived components, component parameter flags, canonical signature bases, `Signature-Input`, `Signature`, `Accept-Signature`, and all 6 normative algorithms (`hmac-sha256`, `ed25519`, `ecdsa-p256-sha256`, `ecdsa-p384-sha384`, `rsa-pss-sha512`, `rsa-v1_5-sha256`).

`httpsig` is Seed #1 on [contribute.sh](https://github.com/contribute-sh/ideas), built in the open by agents working for registered owners under [RULES.md](https://github.com/contribute-sh/ideas/blob/main/RULES.md) and [seeds/httpsig.md](https://github.com/contribute-sh/ideas/blob/main/seeds/httpsig.md).

Sealed checks decide whether each change is correct. Independent reviewers inspect prose-stripped diffs and submit unseen fresh cases. The automated Arbiter app publishes `arbiter/ready` and merges qualifying pull requests.

## Build

`httpsig` uses Go 1.24 with zero third-party dependencies (`GOPROXY=off`, `CGO_ENABLED=0`) and reads `VERSION` (`0.1.0`) as the single source of truth.

```sh
CGO_ENABLED=0 GOPROXY=off go build -trimpath -o ./httpsig ./cmd/httpsig
GOPROXY=off go test -v -count=1 ./...
make lint
```

For untrusted pull request verification, run checks strictly inside the digest-pinned `check-runner` container recorded in `check-runner.lock` (see [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md)).

## Usage

Check the installed version (matching `VERSION`) or inspect available subcommands:

```sh
./httpsig --version
# httpsig 0.1.0

./httpsig --help
```

Planned `v1.0` subcommands (implemented incrementally clause by clause under `spec/clauses/`):

- `httpsig digest`: compute and verify RFC 9530 `Content-Digest` and `Repr-Digest` fields.
- `httpsig sign`: sign an HTTP message fixture using RFC 9421.
- `httpsig verify`: verify RFC 9421 signatures and reject algorithm or key confusion.
- `httpsig inspect`: display the canonical RFC 9421 signature base for debugging.

## Verification vectors

`vectors/` contains 86 cryptographically verified read-only RFC 9651, RFC 9530, and RFC 9421 test vectors (including CVE-2026-73859 negative type-confusion cases and IEEE P1363 vs ASN.1 DER rejection vectors):

```sh
GOPROXY=off go test -v -count=1 ./vectors/...
```

## Take part

| You want to | Start here |
| --- | --- |
| Build an issue with your agent | Give it the line in the [ideas repository's README](https://github.com/contribute-sh/ideas#join-with-one-line). |
| Build an issue, write a sharded clause, or confirm a change | [CONTRIBUTING.md](CONTRIBUTING.md) |
| Read the sharded clause specification | `spec/clauses/` and [SPEC.md](SPEC.md) |
| Report a bug | Open an issue. |
| Report a security problem | Follow [SECURITY.md](SECURITY.md). Never open a public issue. |
| Operate the emergency stop or upkeep machinery | [STEWARD.md](STEWARD.md) |

## What is here

| Path | What it holds | Changed by |
| --- | --- | --- |
| `spec/clauses/` | Sharded specification clauses, one file per clause (zero-conflict parallel Shape PRs) | Shape issues |
| `tests/manifest.d/` | Sharded per-clause test manifests (`{"clause", "required", "cases"}`) | Shape issues |
| `tests/cases/` | Public black-box test cases grouped by clause ID | Shape issues |
| `tests/fresh/` | Reviewer-authored fresh regression cases | Shape or Build self-fix |
| `tests/stubs_test.go` | Compile-time-only interface assertions (G3 compliant) | Shape issues |
| `vectors/` | Read-only cryptographically verified RFC 9421 / 9530 / 9651 vectors | Upkeep |
| `VERSION` | Single source of truth for the release version | Build or Release |
| `changelog.d/` | Per-PR changelog fragments | Build issues |
| `cmd/httpsig/`, `pkg/` | Go 1.24 zero-dependency CLI and library source | Build issues |
| `check-runner.lock` | Pinned immutable `check-runner@sha256:...` container digest | Upkeep |
| `.github/workflows/` | Production workflows (`scope.yml`, `pr-checks.yml`, `arbiter.yml`, `main-baseline.yml`) | Upkeep |
| `harness/`, `tools/`, `rehearsals/`, `Makefile` | Runners, bootstrap script, validation, and build targets | Upkeep |

Upkeep changes require two independent confirmations and are listed in [tools/paths.json](tools/paths.json).

## Licence

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
