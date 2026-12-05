<img src="assets/quirekit.png" width="112" height="112" alt="Quirekit logo">

# Quirekit

Quirekit compiles selected assessment evidence into an offline review bundle. A reviewer can see what the assessor observed, compare the conditions exercised at retest, and open the exact excerpt behind each claim. The reviewer records the decision and its scope.

## Quickstart

Build with a current stable Rust toolchain, or download a packaged build from [GitHub Releases](https://github.com/git-vac/quirekit/releases).

```sh
cargo build --locked
cargo run --locked --example prepare-fixtures -- example
cargo run --locked -- build --case example/comparable.json --out out/comparable
cargo run --locked -- build --case example/inconclusive.json --out out/inconclusive
cargo run --locked -- verify out/comparable
cargo run --locked -- verify out/inconclusive
```

Open `out/comparable/index.html` and `out/inconclusive/index.html` directly in a browser. Copy the entire bundle directory to move it. Both commands work with local files, and a copied bundle opens and verifies without the source case. `build` requires a new output directory. If publication is interrupted after the output directory was created, run `verify` to check completeness and retry with a fresh path. Quirekit publishes `manifest.json` last.

## Compare the example reports

The Birch and Alder support tenants, their users, and all captures are fictional. `prepare-fixtures` generates the synthetic original captures in the ignored `example/private/` directory. The original trace records HTTP 200. A separate state capture records the change to Alder’s ticket.

| Generated report | What the retest establishes | Recorded reviewer decision |
| --- | --- | --- |
| [Comparable](reports/comparable/index.html) | The same actor, operation, target, fixture, and starting state produced HTTP 403. The independent capture shows the ticket stayed at normal priority. | Closed under the tested conditions |
| [Inconclusive](reports/inconclusive/index.html) | An observer received the same HTTP 403 and the ticket stayed unchanged. The original request used an agent identity. | Open for review |

The links open the HTML files on GitHub. For the rendered reports and working excerpt links, download the example bundles from the release or open the checked-out files directly on disk.

## Prepare a case

- Start with one of the case JSON files in `example/`. List originals under `private/` and client-facing JSON derivatives under `redacted/`, both relative to the case file. Give every artifact a distinct stable ID, declare the source for each derivative, and describe its transformation and original collection context. Use client-safe IDs and metadata because the selection includes them. Artifact IDs use lowercase letters, digits, hyphens, and underscores and start with a letter or digit. Paths use portable ASCII names with `/` separators. Quirekit rejects traversal, symbolic links, Windows junctions, and other reparse points. Keep the source tree unchanged during compilation.
- Give each selected excerpt an ID, a derivative ID, and a [JSON Pointer](https://www.rfc-editor.org/rfc/rfc6901). `/trace` selects the `trace` member, `/records/0` selects the first array item, and the empty pointer selects the whole document. `~0` and `~1` encode `~` and `/` in member names. Quirekit rejects unresolved pointers and duplicate object keys. It serializes the selected JSON value into its own file. Review selected values, case prose, and provenance for disclosure before sending a bundle.
- Link every claim and reviewer decision to excerpt IDs. For each phase, the request excerpt supplies `actor`, `operation`, `target`, `fixture`, and `http_status`. A different original supplies the state excerpt with `target`, `fixture`, `before`, and `after`. Version 1 expects the original to record a successful request and a state change. It accepts a reviewer’s `closed` disposition only when the conditions match, the retest records HTTP 403, and the separate state capture shows no change. A reviewer can keep a comparable finding open.

## Bundle and verification

The bundle contains `index.html`, `manifest.json`, and `evidence/<excerpt-id>.json` for each selected excerpt. The versioned manifest records each excerpt’s SHA-256, its JSON Pointer in the derivative, derivative and original IDs, collection context, findings, and attributed decisions. Original files, local source paths, and unselected values stay with the assessor.

`verify` checks the bundle inventory, hashes, evidence references, retest rules, and the exact generated HTML. The original unsigned bundles from v0.1.0 still work and report their unsigned status. Hashes detect changes against a trusted manifest. A rewritten unsigned manifest and matching files can pass unsigned verification.

## Signed publisher handoff

The publisher can attach a detached [Minisign](https://github.com/jedisct1/minisign) signature over the exact bytes of `manifest.json`. Keep the signing key in a separate publisher-controlled directory. For a first handoff, create a password-protected key pair once and sign the completed bundle.

```sh
minisign -G -p ../publisher.pub -s ../publisher.key
quirekit sign out/comparable --secret-key ../publisher.key
```

Quirekit checks the bundle before signing and adds `manifest.json.minisig`. The signing command prints the public key's SHA-256 fingerprint, computed over the decoded Minisign public key bytes. Send `out/comparable/` as a directory or archive. Give the reviewer `publisher.pub` separately and confirm the fingerprint over an authenticated channel they already trust. Keep the public key outside the received directory.

```sh
quirekit verify received/comparable --public-key publisher.pub --fingerprint EXPECTED_SHA256
```

Replace `EXPECTED_SHA256` with the confirmed 64-digit fingerprint. A separately trusted public key also works on its own with `--public-key`. That option requires a valid signature and fails if the signature is removed. A bundle carrying a signature requires an external public key. An unsigned bundle can still be checked with `quirekit verify <bundle>`. Reviewers expecting a signed handoff should always use `--public-key`.

An independent Minisign CLI can check the same detached signature with `minisign -Vm received/comparable/manifest.json -p publisher.pub`. Use Quirekit for the full check of the signed manifest, selected files and report. The signature authenticates the manifest against the trusted publisher key. The assessment claims, capture provenance, and reviewer identity remain declarations in that manifest.

Run the workflow tests with `cargo test --locked`. They generate disposable signing keys at runtime. Set `QUIREKIT_TEST_MINISIGN` to a Minisign executable to exercise interoperability in both directions.
