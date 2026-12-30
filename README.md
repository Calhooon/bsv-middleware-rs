# bsv-middleware-rs

Framework-independent BRC-31 authentication and BRC-29 payment middleware for
BSV, with an optional Axum payment gate. Supply storage and a header service;
the crate supplies protocol verification.

This tree is **0.7.2** (`Cargo.toml` says 0.7.2); each release is the tag
`v<version>`, published on crates.io as the same version. It depends on
**bsv-rs 0.9** (0.9.15 or later) and **bsv-middleware-core 0.5** (0.5.4 or
later, the payment check) by caret, and the re-exported bsv-rs types come from that
line, so a consumer moves bsv-rs and this crate together.
[CHANGELOG.md](CHANGELOG.md) records each release, and under Unreleased what
this tree holds past the last one; the repository's Releases
page carries one Release per tag.

## Install

```toml
[dependencies]
bsv-middleware-rs = { version = "0.7.2", features = ["axum"] }
```

The `axum` feature (off by default) adds the Axum 0.8 gate in `axum_layer`.
Authentication uses `SessionStorage`; payment persistence uses
`PaymentStorage`. [src/lib.rs](src/lib.rs) lists the public exports.

## Payment verification

`verify_payment` (over a `std::io::Read`) and `verify_payment_async` (over an
`AsyncByteSource`) hand an Atomic BEEF (BRC-95) to `bsv-middleware-core`'s
payment check: the derived payment output and price, then each proof root
against the configured `HeaderService`, then the scripts of the unproven
transactions under the node's word of the spend's era. A coin whose creator
the payment proves at or above the Genesis height is read in its era; a coin
whose creator it does not prove is read under every era its height can lie in,
and where those differ the payment is not judged. They fetch no missing proof.
An `Err` is the byte source's failure, or an empty expected script: it says
nothing about the payment and is never an acceptance.

A payment in which an unproven transaction spends a coin proven below the
Genesis height (620,538 on mainnet) is not judged (`NotJudged`, cause
`beforeGenesis`; the gate's 422): these doors do not read a script under the
rules before Genesis. A payer who holds such a coin first moves it in a
transaction of its own and, once that transaction is mined, pays with the new
coin and its proof.

The check holds a payment whole while it judges it, so these doors read at
most `DEFAULT_PAYMENT_BYTES_LIMIT` bytes (614,400, 600 KiB) and answer a
larger payment `SizeNotJudged`; `verify_payment_with_bytes_limit` and
`verify_payment_async_with_bytes_limit` take the host's own figure. The
check's working memory is a multiple of the payment's bytes: measured at 34 to
42 bytes of heap for each payment byte on the smallest links a chain can have
(23.3 MB for a payment of 558 KB). A host that names a larger figure sizes its
memory by that multiple of it, for each payment it judges at once. No count
bounds a payment within the figure.

A `HeaderService` answers `merkle_root_at`, and may answer `mining_tip` (the
chain's tip), `chain_params` (mainnet's unless the host says otherwise) and
`tip_height`. With no tip named the spend is judged at the latest activation
the chain's parameters know. A host of a chain that is not mainnet names its
chain's parameters by overriding the provided `chain_params`: without it, its
payments are judged at mainnet's activation heights.

| PaymentVerdict | Meaning |
|---|---|
| `Verified` | The output pays the derived key at least the price and every merkle root is a block header's. |
| `Underpaid` | The output pays the derived key less than the price. |
| `WrongScript` | The output is not locked to the expected BRC-29 script. |
| `NoHeaderService` | No header service is configured: a server fault, checked before anything else. |
| `RootMismatch` | The header at the proof's height carries a different merkle root. |
| `Unverifiable` | The payment cannot be verified; `UnverifiableReason::is_server_side()` says whether the server (header lookup failed, mining tip unreadable) or the payer is why; `is_decline()` marks a payment not judged at a bound of this host (its size, a script's memory, a check that reads the chain's tip where the host names none through `HeaderService::mining_tip`), or whose spend the check did not settle (`NotJudged`, with its `cause`). |

`verify_payment_output_only` and its async form check the output alone (no
header service, no BEEF structure, no spends, no roots), for a host whose next
step checks the transaction itself. The payment core is
[src/payment_core.rs](src/payment_core.rs); its vector contract is the 22
cases of
[tests/vectors/brc29-payment-vectors.json](tests/vectors/brc29-payment-vectors.json),
run by `tests/conformance_brc29.rs`.

## The Axum door

The `axum` feature exports `PaymentGate`, `require_payment` and
`VerifiedPayment`. The gate runs after authentication (it reads the request's
`AuthContext`) and before the handler. It accepts the payment in the
`x-bsv-payment` header or, when that header names no `transaction`, as the
request body, which it reads and verifies; the 402
challenge names the transports in the reference's names, the header alone
(`x-bsv-payment-transports: header`): the body transport is this crate's own.
The gate reads at most `DEFAULT_PAYMENT_BYTES_LIMIT` bytes of a payment
(614,400, 600 KiB), in the header or the body, or the figure the host names
with `PaymentGate::with_payment_bytes_limit`; a larger payment is refused
before any of it is parsed or verified, 413 `ERR_PAYMENT_SIZE` with
`budget` (the figure in force), `size` where known, and a `description`
that says it was not judged: a bound of this host, not a rule of the chain,
and no verdict on the payment (`UnverifiableReason::SizeNotJudged`,
`is_size_decline()`, `size_decline_body()`; the 413 carries the reason in
its extensions, for a host's one `payment.not_judged` log line). The bound is on the payment's
bytes alone; a request whose payment is in the header keeps its body. An
ordinary payment is about a kilobyte (in 727 real payments the median was
1.2 KB and the largest 434 KB); a host that must read a larger payment names
its figure, and sizes its memory by the multiple above. The figure is
provisional: it is read again at each bsv-rs pin of this crate and raised to
the door's natural figure when a pin allows it. The reference's payment middleware names 4 MiB as the
limit on the payment part of a multipart body, a transport it leaves off by
default (`enableMultipart = false`), and answers a larger part 413 with
`ERR_MALFORMED_PAYMENT` (ts-stack@57c5f13
`packages/middleware/payment-express-middleware/src/index.ts:366`, `:368`,
`:268-273`); the status here matches, the code differs on purpose (not
judged is not malformed), and the default here is lower.
The gate takes a payment only as Atomic BEEF (BRC-95), the form a BRC-100
wallet's `createAction` returns: a transaction with no Atomic prefix is
answered 400 `ERR_INVALID_PAYMENT` with a description of what to send, before
the prefix is spent and before the handler. The bytes the payer sent are
judged, and passed to the handler in `VerifiedPayment::transaction`; a BEEF
whose one fault is an entry the payment does not depend on is re-formed as
the reference re-forms it, the declared transaction with its own dependency
closure alone; where a spend is refused in that closure, the answer is 400
`ERR_INVALID_PAYMENT` for an invalid BEEF.

The gate's statuses and codes are the reference payment middleware's
(ts-stack@57c5f13 `packages/middleware/payment-express-middleware/src/index.ts`)
for every situation the reference answers, except the situations
[docs/REFERENCE-DIFFERENCES.md](docs/REFERENCE-DIFFERENCES.md) lists with an
answer of the reference's own, and a payment the client presented
is never answered with a 402 (a client pays on a 402): a payment that pays too
little or another key is 400 `ERR_INVALID_PAYMENT`; a header that does not
parse, or whose prefix, suffix or transaction is not canonical base64, is 400
`ERR_MALFORMED_PAYMENT`; the same payment presented again is 409
`ERR_PAYMENT_REPLAYED`, another transaction under a spent prefix 400
`ERR_INVALID_DERIVATION_PREFIX`, a prefix past its window 409
`ERR_PAYMENT_REPLAYED`; a header service that cannot answer is 503
`ERR_HEADER_SERVICE_UNAVAILABLE`; every 503 carries `retryable: true` and
`Retry-After: 5`. A spend not judged
(`UnverifiableReason::is_decline`) is 422 `ERR_PAYMENT_NOT_JUDGED`, its body
naming the `cause`, and the payer presents the same payment again; no header
service 500 `ERR_PAYMENT_INTERNAL`. The answers the reference has none for are
listed in [docs/REFERENCE-DIFFERENCES.md](docs/REFERENCE-DIFFERENCES.md). The
gate does not internalize the payment: the handler receives `VerifiedPayment`
and internalizes it with its wallet, and answers a wallet that does not newly
accept it with `VerifiedPayment::not_newly_accepted_response()` (409
`ERR_PAYMENT_REPLAYED`, naming `txid`, `derivationPrefix`,
`derivationSuffix` and `senderIdentityKey`) and a wallet call that ends in an
error with `VerifiedPayment::wallet_error_response(&error)` (400
`ERR_PAYMENT_FAILED`, the crate's fixed sentence; the wallet's text only in
the response's `PaymentLogLine`, for the host's log, with the payment's
`txid`, `derivationPrefix`, `derivationSuffix` and `senderIdentityKey`).

After every wallet error the gate releases the payment's prefix back to that
payment's transaction (`PaymentStorage::release_derivation_prefix_for`); at a
store that keeps the attempt's mark (`MemoryPaymentStorage` does) a release
frees the hold of its own attempt alone. The same
payment presented again reaches the handler once more, with
`VerifiedPayment::retaken` set (`PrefixSpend::Retaken`). A re-take whose
wallet call ends in an error again is released again, so the payment
presented after it reaches the handler again; a re-take that is served is
spent for good, and the payment presented after it is 409 before the
handler. On a re-take the handler serves a wallet answer of accepted, also
when the wallet says it already held the transaction (`isMerge: true`); on
any other attempt such an answer is `not_newly_accepted_response()`. Another
transaction under the released prefix stays 400
`ERR_INVALID_DERIVATION_PREFIX`, and of two presentations at once one
reaches the handler. This holds where the store answers the release and the
re-take exactly (`MemoryPaymentStorage` does) and every gate that shares a
wallet identity uses one store. A host's store that keeps the provided
`release_derivation_prefix` releases nothing: the payment presented again is
409 `ERR_PAYMENT_REPLAYED`. A store that binds releases to attempts
implements `spend_derivation_prefix_for` and `release_derivation_prefix_for`
together; the provided ones call the two methods without the attempt's mark.
A release that does not happen is noted on the
wallet error's `PaymentLogLine` (`released=false`, and `releaseError="…"`
when the store failed).

A handler answers `wallet_error_response` only for its wallet call's error,
before any paid work and with nothing served, and never moves that answer's
extensions onto another answer: the re-take serves the payment again. A
wallet whose answer carries no `isMerge` (bsv-rs's `InternalizeActionResult`
has `accepted` alone) is read as newly accepted when `accepted` is true; the
gate's record of the prefix is then the only guard against serving one
payment twice, so every gate that shares that wallet identity uses one exact
store. The example (`examples/axum_server.rs`) shows the handler's wallet
call and its three answers, and its auth layer writes each answer's
`PaymentLogLine` to its log.

The full check (`verify_payment`, `verify_payment_async`), called directly,
answers a BEEF with no Atomic prefix `UnverifiableReason::NotAtomic`. The
output-only check judges the transaction written last of such a BEEF and
holds no rule about its other entries.

BRC-105 says each `derivationPrefix` can only be used once, so the gate
records every prefix it issues in a `PaymentStorage` for the store's TTL
(`PaymentGate::with_prefix_store`; by default `MemoryPaymentStorage` and one
hour) and spends it for the payment's txid when a payment under it is
verified (`PaymentStorage::spend_derivation_prefix_for`); a second payment under
the same prefix is refused before the handler or its wallet is called (but
for the re-take after a wallet error, above): the same transaction 409
`ERR_PAYMENT_REPLAYED`, another 400 `ERR_INVALID_DERIVATION_PREFIX`. The reference keys replay by the txid
alone.

`tools/reference-client/` drives the example server with the reference's own
client (`@bsv/sdk` `AuthFetch`); CI runs it.

The derivation prefix a 402 issues is the 48-byte nonce of the reference's
shape: 16 random bytes and the whole 32-byte HMAC of them under the protocol
`[2, "server hmac"]`, made with the wallet's `create_hmac` and checked with
its `verify_hmac` (MATCH in shape and protocol: ts-stack@57c5f13
`packages/sdk/src/auth/utils/createNonce.ts:27-42`, `verifyNonce.ts:58-75`).
A 32-byte prefix issued by an earlier release is still accepted, its 16 tag
bytes compared in constant time, and will stop being accepted in a later
release; a host should run this release for longer than a prefix's lifetime
(the store's TTL, an hour by default) before taking that later one.

[examples/axum_server.rs](examples/axum_server.rs) wires the gate behind a
BRC-31 auth layer with in-memory sessions:

```sh
cargo run --example axum_server --features axum
```

It listens on port 3000 with `POST /.well-known/auth` (the handshake),
`GET /api/hello` (authenticated) and `POST /api/generate` (authenticated, 100
satoshis). The example configures no header service, so the paid route
refuses every payment with a 500 until a `HeaderService` is supplied.

## Build and gate

[tools/gate.sh](tools/gate.sh) is the gate: it holds every command a pull
request must pass and the version of every tool those commands use.

```sh
tools/gate.sh           # every step
tools/gate.sh --list    # the steps
tools/gate.sh clippy    # one step
```

It needs git, python3 and rustup, with the Rust version named at the top of the
script, its wasm32 target, rustfmt and Clippy; the `reference-client` step also
needs Node and npm. It installs cargo-nextest itself, under the target
directory.

That Rust version is moved by a change of its own; the release workflow
builds the package it publishes on the toolchain it names itself
(`toolchain: stable` in [release.yml](.github/workflows/release.yml)).

| step | what it runs |
|---|---|
| `secrets` | the scan for keys and tokens |
| `locks` | at most one bsv-rs in a committed lock |
| `fmt` | formatting |
| `clippy` | Clippy on every target with all features, then on the library with the default features, with `axum` alone and for wasm32 |
| `test` | every test with all features under cargo-nextest, the doc tests, and a build of the library with `axum` alone |
| `vectors` | the BRC-29 vectors and the payment tests, with the default features |
| `wasm32` | a build for `wasm32-unknown-unknown` |
| `reference-client` | the example server, driven by the [reference's own client](tools/reference-client/README.md) |

[.github/workflows/ci.yml](.github/workflows/ci.yml) runs the same steps, one job
each, on pull requests, on main and on a release tag. A pull request to main that
changes only documents (this page, the changelog, the release page, the pages of
`docs/`, the licences) builds nothing, and every check still reports; every other
pull request builds whole. Main's own copy of the script decides which files are
documents, so a change of that list holds once it is merged. `secrets` and
`locks` run on all of them.

A default filter leaves no test out, and a failing test is not retried: the gate
gives nextest an empty configuration in place of `.config/nextest.toml`. A pull
request that changes one of the gate's own files carries a warning in every check
that names the files it changes, to be read line by line. Those files are all of
`tools/`, `.github/`, `.config/` and `.cargo/`, `.gitmodules`, and in any folder
`.gitattributes` and the settings of rustfmt and Clippy. The sources, the tests,
the examples and the manifest are not among them: they are always built whole.

[tools/gate-trial.sh](tools/gate-trial.sh) shows, without a build, what a hosted
job decides for each kind of change and that a failed command fails its step. It
needs git and python3, no package, and works only in a folder it makes.

[RELEASING.md](RELEASING.md) defines the required checks and tag-based trusted
publishing. [deny.toml](deny.toml) is the stack's template for
`cargo deny check`. [tests](tests) contains the streaming and resource
witnesses.

Dependabot moves the stack's crates daily at 18:00Z under
[.github/dependabot.yml](.github/dependabot.yml).

Licensed under MIT OR Apache-2.0, as declared in [Cargo.toml](Cargo.toml).
A line of a trial.
