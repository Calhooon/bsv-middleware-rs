# Changelog

## [Unreleased]

- The Axum gate answers a payment whose bundle carries a proven transaction the payment does not rest on, and one of whose own transactions has a spend refused, as an invalid bundle: 400 `ERR_INVALID_PAYMENT`, its description naming `UnrelatedTransaction` and the entry's offset. A spend not yet final, or of a coinbase not yet mature, is a refused spend here. The same holds where the entry it does not rest on is not proven. The payer sends the payment's own transactions alone, each mined one with its own proof. A bundle whose one fault is such an entry, its spends sound, is taken, and the handler receives the payment with its own dependency closure alone.
- The crate requires `bsv-middleware-core` 0.5.4 (caret).

## [0.7.2] - 2026-12-24

- The payment check judges a payment's scripts under the node's word of the spend's era. `verify_payment`, `verify_payment_async` and the Axum gate hand a payment to `bsv-middleware-core` 0.5.2's check and give its answer in this crate's types. A coin whose creator the payment proves at or above the Genesis height is read in the era of its proven height; a coin of an unproven creator is read under every era its height can lie in: taken where all pass, refused where all fail, not judged where they differ. What a caller meets: a spend the node's rules of its era refuse is `SpendRefused` (400), and one the payment does not settle is not judged (422).
- A payment in which an unproven transaction spends a coin proven below the Genesis height (620,538 on mainnet) is not judged: 422, cause `beforeGenesis`. These doors do not read a script under the rules before Genesis, and answer the same where the height of an unproven creator's coin can lie below it. A payer who holds such a coin first moves it in a transaction of its own and, once that transaction is mined, pays with the new coin and its proof.
- A payment that gives a proven parent by its id alone, where the parent's bytes are needed, is not judged: 422, cause `other`. The payer presents the same payment with that transaction's bytes.
- A payment is Atomic BEEF (BRC-95) at the full verifiers, as it is at the gate: a BEEF with no Atomic prefix is the new `UnverifiableReason::NotAtomic`. A caller that hands them plain BEEF sends the Atomic form, as a BRC-100 wallet's `createAction` returns it. `SubjectNotLast` and `SubjectNotDetermined` stay for a host's match; no door answers them.
- A payment is held whole while it is judged, and the check's working memory is a multiple of the payment's bytes: measured at 34 to 42 bytes of heap for each payment byte on the smallest links a chain can have (23.3 MB for a payment of 558 KB). `verify_payment` and `verify_payment_async` read at most `DEFAULT_PAYMENT_BYTES_LIMIT` bytes (614,400) and answer a larger payment `SizeNotJudged`; the new `verify_payment_with_bytes_limit` and `verify_payment_async_with_bytes_limit` take the caller's figure. A caller that hands them larger payments names one, and sizes its memory by that multiple of it.
- Every merkle root is asked of the header service before any script runs, so a payment refused for its scripts has its headers asked, and a root that does not match is answered ahead of a spend's refusal. The tip is asked at most once, after the roots, and only where it can change the answer: for a lock time in force, for a coinbase the payment proves, or for the era of a spend where the block after the payment's highest proof is below the latest activation. A payment whose newest proof is above that activation, with no lock time and no coinbase, asks for no tip.
- New variant `UnverifiableReason::NotJudged { offset, txid, input, cause, detail }`, with `is_decline()` true. The gate's 422 `ERR_PAYMENT_NOT_JUDGED` names its `cause` (`coinEraUnsettled`, `beforeGenesis`, `memoryBudget`, `needsTip`, `other`) and carries `data` in the wallet server's members; the 400 of a refused spend carries `data` with `ERR_SPEND_REFUSED`, `ERR_NOT_FINAL` or `ERR_IMMATURE_COINBASE`. No status and no top-level code is added.
- Two provided methods on `HeaderService`: `chain_params()` (mainnet's; a service of another chain names its own, or its payments are judged at mainnet's heights) and `tip_height()` (the height of `mining_tip()`; a service that answers it in fewer requests overrides it).
- A release of a derivation prefix frees the hold of its own attempt alone, at a store that keeps the attempt's mark: `PaymentStorage` gains the provided `spend_derivation_prefix_for` and `release_derivation_prefix_for`, which carry the attempt's `AttemptToken` and by default call the two methods they extend; `MemoryPaymentStorage` implements them, and its unmarked `release_derivation_prefix` frees an unmarked hold alone.
- The gate judges, and hands to the handler, the bytes the payer sent; it re-forms a BEEF only where that BEEF's one fault is an entry the payment does not depend on.
- No text asks a payer for a second payment. The 413, the 422 and the wallet error's sentence ask for the same payment again. The 400 of a prefix spent by another transaction says not to pay a second time: the payment is the host's to settle or return. The 400 of a payment not yet final, or of a coinbase not yet mature, names the rule and carries `lockTime` or `coinbaseHeight` in `data`; it asks for nothing.
- An empty expected script is an `Err` of kind `InvalidInput` at the full verifiers.
- Builds on bsv-rs 0.9.15 and later 0.9 releases, and `bsv-middleware-core` 0.5.2 and later 0.5 releases, by caret. The 22 BRC-29 vectors are unchanged; each is presented as Atomic BEEF.

## [0.7.1] - 2026-12-09

- Builds on bsv-rs 0.9.6 and later 0.9 releases (`bsv-rs = "0.9.6"` by caret; 0.9.6 resolves; the features unchanged: `auth`, `wallet`, `transaction`).
- The signed request headers take the content type by its exact name: `transport::filter_signable_headers` (bsv-rs 0.9.6's `signed_request_headers`) signs the header named `content-type` alone, as the reference's client and auth middleware read it; a header whose name is longer and begins `content-type` (`Content-Type-Options`) is left out of the list, as every other unsigned header is. `build_request_payload` and `HttpRequestData::to_payload` build their preimages from that list. What a caller meets: a host that builds a request's preimage with these helpers from headers holding such a name signs and verifies it without that header, as the reference's middleware does; a client that signs with these helpers signs it the same way. The content type itself, its value's rule (`multipart/form-data` whole, any other its media type) and every other header are unchanged. Pinned by `a_name_that_begins_content_type_is_not_the_content_type`.
- `verify_payment_async` asks the header service's mining tip for every entry `verify_payment` asks it for (bsv-rs 0.9.6's `AsyncStreamVerifier`, bsv-rs #1512); the Axum gate reads through `verify_payment`.
- The 22 BRC-29 vectors are unchanged.

## [0.7.0] - 2026-12-09

- Builds on bsv-rs 0.9.5 and later 0.9 releases (`bsv-rs = "0.9.5"` by caret; 0.9.5 resolves; the features unchanged: `auth`, `wallet`, `transaction`).
- Breaking by the dependency: the re-exported bsv-rs types (`Kind`, `Reason`, `AsyncByteSource`, `MiningCheck`, `SpendRefusal`) and `From<bsv_rs::Error>` now come from bsv-rs 0.9; a consumer moves bsv-rs and this crate together. `Kind`, `Reason`, `MiningCheck` and `SpendRefusal` are `#[non_exhaustive]` there: a match on one ends in a wildcard arm. Added by this crate: `HeaderService::mining_tip` (a provided method), `UnverifiableReason::MiningTipNotNamed`, the re-export of bsv-rs's `ChainTip`, `PaymentStorage::spend_derivation_prefix` (a provided method) and `PrefixSpend`, and in `axum_layer` `PaymentLogLine`, `VerifiedPayment::txid`, `VerifiedPayment::wallet_error_response` and `VerifiedPayment::not_newly_accepted_response`; no public item is removed. Changed in signature: the BRC-104 helpers `transport::filter_signable_headers`, `transport::build_request_payload`, `HttpRequestData::to_payload` and `HttpResponseData::to_payload` return `bsv_rs::Result` (below).
- The payment door (`verify_payment`, `verify_payment_async`, and the Axum gate through them) runs each input's script under a memory budget of 32,000,000 bytes per stack (bsv-rs's `script::LEGACY_DEFAULT_MEMORY_LIMIT`), one step's working memory included. A spend that would pass it is `Unverifiable(SpendRefused)` with `SpendRefusal::Resource`, declined before the allocation, no verdict on the script.
- A decline is read by type: `UnverifiableReason::is_decline()` (new, additive) is true for `SizeNotJudged` and for a `SpendRefused` whose `why` bsv-rs reads as a decline (`SpendRefusal::is_decline`: a resource bound, or the reader's `NotJudged`). Its description says it was not judged: "transaction {txid} at offset {offset} input {input} is not judged: {why}: a bound of this host, not a rule of the chain, and no verdict on the payment". The Axum gate answers a declined spend 422 `ERR_PAYMENT_NOT_JUDGED` (`status`, `code`, `description`), not the payer's 400. A host that answers verdicts itself reads `is_decline()` before its other arms. Pinned by `a_spend_past_the_memory_budget_is_not_judged_422`.
- A derivation suffix that takes the BRC-29 key id (`"<prefix> <suffix>"`) past 800 bytes is refused by the wallet as a bad argument of the payer's (bsv-rs 0.9: `Error::WalletRefusal` of class `InvalidParameter`, "The keyID parameter must be no more than 800 length."): `brc29_locking_script` answers `UnverifiableReason::KeyDerivation`, and the gate the payer's 400 `ERR_INVALID_PAYMENT`. Pinned by `a_key_id_past_the_wallets_bound_is_the_payers_key_derivation` and `a_suffix_past_the_wallets_key_id_bound_is_the_payers_400`.
- The reader's `NotJudged` verdict, a local decline of the reader, is `Unverifiable(SpendRefused)` with `SpendRefusal::NotJudged`; this crate sets no work budget and no chain parameters, so its doors do not meet it. A reader verdict this crate does not read is an `Err` of `verify_payment` and `verify_payment_async`, never an acceptance.
- The door's spends are judged by bsv-rs 0.9's default evaluation mode: an unlocking script must be push-only at a transaction version of 1 or below (a version-2 spend whose unlocking script is not push-only is judged by its scripts), and the ten Chronicle opcodes (`OP_2MUL`, `OP_2DIV`, `OP_VER`, `OP_VERIF`, `OP_VERNOTIF`, `OP_SUBSTR`, `OP_LEFT`, `OP_RIGHT`, `OP_LSHIFTNUM`, `OP_RSHIFTNUM`) run at every transaction version. A splice operand is bounded at nine bytes and `int64`. Pinned by `the_door_judges_spends_by_the_default_mode_of_bsv_rs_0_9`.
- The reader judges a BEEF whatever the order of its entries: a child written before its parent is held until the parent is read.
- With no Atomic prefix the payment is the transaction written last, and it must be one no unproven entry of the same BEEF spends (no input of an entry written in full without a BUMP index names it, whichever output). `verify_payment` and `verify_payment_async` ask the reader once the BEEF is read whole (bsv-rs 0.9.3's `StreamVerifier::last_entry_spend` and `AsyncStreamVerifier::last_entry_spend`) and keep nothing of their own to learn it; their memory is the reader's. When an unproven entry spends it the answer is the door's own word, `Unverifiable(UnverifiableReason::SubjectNotLast { last, spent_by })`: "This door judges the transaction written last: write the payment last. The transaction written last is {last}; {spent_by}, written before it, spends it." When the reader cannot tell (the transaction written last is also written before it, in full or as a txid alone) the answer is `Unverifiable(UnverifiableReason::SubjectNotDetermined { last, reason })`, never an acceptance: "... Write each transaction once with the payment last, or name the payment with an Atomic prefix." Neither asks a header or judges an output. A BEEF carrying no transaction in full is `NoTransaction` as before. An entry proven by a BUMP is a mined transaction whose root the door holds to a header, and is not counted as a spender. A BEEF with an Atomic prefix is judged by the transaction the prefix names. The Axum gate takes Atomic BEEF only (below), so it meets neither answer; a host that calls the door itself answers them (this crate's words: 400 `ERR_SUBJECT_NOT_LAST` with `last` and `spentBy`, 400 `ERR_SUBJECT_NOT_DETERMINED` with `last` and `reason`). Both reasons are new and additive (`UnverifiableReason` is `#[non_exhaustive]`); a host that matches it with a catch-all arm answers them as that arm answers. Pinned by `with_no_prefix_a_last_transaction_another_entry_spends_is_the_doors_own_refusal`, `with_no_prefix_a_last_transaction_also_written_before_it_is_not_determined`, `the_same_transactions_written_in_order_or_named_by_a_prefix_are_judged_by_their_output`, `with_no_prefix_a_proven_entry_that_spends_the_last_transaction_leaves_it_the_payment`, `a_beef_with_no_transaction_in_full_pays_nothing_at_every_full_door`, and `tests/payment_flat_memory_subject.rs` (at 100,000 unproven links the door's peak is the same whether the transaction written last is the payment or is spent by the entry before it).
- The output-only checks (`verify_payment_output_only`, `verify_payment_output_only_async`) keep their answers. For a BEEF with no Atomic prefix they judge the transaction written last and hold no rule about the other entries: they do not ask whether another entry spends it. A host that wants that rule calls `verify_payment` or `verify_payment_async`, or takes the payment as Atomic BEEF, as the Axum gate does.
- The Axum gate takes a payment only as Atomic BEEF (BRC-95), the form a BRC-100 wallet's `createAction` returns and the form the reference's payment middleware reads. A transaction with no Atomic prefix (a plain BEEF, a raw transaction) is answered 400 `ERR_INVALID_PAYMENT`, "The payment transaction is not Atomic BEEF. Send the payment as Atomic BEEF (BRC-95): the prefix 01010101 and the payment's txid, then the BEEF of the payment and its ancestry, as a BRC-100 wallet's createAction returns it.", before the prefix is spent and before the handler: the payer may send the same payment as Atomic BEEF under the same prefix. A client that sends plain BEEF moves to Atomic BEEF. Pinned by `a_payment_with_no_atomic_prefix_is_400_before_its_prefix_is_spent` and `a_plain_beef_whose_last_transaction_is_spent_or_repeated_is_400_not_atomic`.
- The gate re-forms a payment as the reference does for its wallet: the declared transaction with its own dependency closure alone (bsv-rs's `Beef::to_binary_atomic`). Those bytes are judged, and `VerifiedPayment::transaction` carries them; an entry of the BEEF sent that the payment does not depend on is neither judged nor passed on. A BEEF that does not parse whole is judged as sent, and refused. Pinned by `the_handler_receives_the_declared_payment_and_its_dependency_closure_alone`.
- The gate's statuses and codes are the reference's (bsv-blockchain/ts-stack@57c5f13 `packages/middleware/payment-express-middleware/src/index.ts`) for every situation the reference answers, except the situations `docs/REFERENCE-DIFFERENCES.md` lists with an answer of the reference's own; a payment the client presented is never answered with a 402, since a client pays on a 402 and its payment is already sent. What a host or a client changes:
  - A payment that pays too little, or pays another key: 400 `ERR_INVALID_PAYMENT`, no challenge, the prefix kept.
  - A payment whose `derivationPrefix`, `derivationSuffix` or `transaction` is not canonical base64 (the standard alphabet, not empty, padded, no bits past the last byte; the reference's `isCanonicalBase64`): 400 `ERR_MALFORMED_PAYMENT`, "The X-BSV-Payment header is malformed.", before the prefix is checked or spent. A client sends each member as standard padded base64.
  - The gate spends a prefix for the payment's txid (`PaymentStorage::spend_derivation_prefix`, answering `PrefixSpend`). The same payment presented again: 409 `ERR_PAYMENT_REPLAYED`, "This payment was already used.". Another transaction under a spent prefix: 400 `ERR_INVALID_DERIVATION_PREFIX`, "The derivation prefix was already used by another transaction (BRC-105: each prefix pays once). Nothing was internalized; request a fresh challenge.". A prefix past its window, one the store never recorded, or a spent prefix at a store that keeps no transaction per prefix: 409 `ERR_PAYMENT_REPLAYED`, "This payment was already used, or its derivation prefix has expired.". No challenge with any of them. `MemoryPaymentStorage` keeps the transaction each prefix was spent by for the rest of its window. A host's own store answers `spend_derivation_prefix` to tell the two apart; one that implements only `consume_derivation_prefix` keeps the provided method, and its spent prefixes are 409 whichever transaction comes. The 409 for a prefix the gate cannot spend carries a `PaymentLogLine`, `payment.prefix_refused txid=… derivationPrefix=… derivationSuffix=… senderIdentityKey=…`, for the host. `PrefixSpend` is `#[non_exhaustive]`: a host's match on it ends in a wildcard arm.
  - A header service that cannot answer (a root, the mining tip): 503 `ERR_HEADER_SERVICE_UNAVAILABLE`. No header service: 500 `ERR_PAYMENT_INTERNAL`, answered before the payment is read. A client or a host that keys on these codes reads these two.
  - Every 503 the gate answers (`ERR_PAYMENT_UNAVAILABLE`, `ERR_HEADER_SERVICE_UNAVAILABLE`) carries `"retryable": true` in its body and `Retry-After: 5` (`RETRY_AFTER_SECONDS`, new): a challenge that cannot be made or recorded, a prefix the store cannot spend, a header service that cannot answer. Each is meant to be retried with the same request; none spends the prefix.
  - The handler answers its wallet's outcome through `VerifiedPayment`: `not_newly_accepted_response()` for a result that is not newly accepted (`accepted` not `true`, or `isMerge` present and not `false`), 409 `ERR_PAYMENT_REPLAYED` naming the payment's `txid`, `derivationPrefix`, `derivationSuffix` and the payer's `senderIdentityKey`; `wallet_error_response(&error)` for a call that ends in an error, 400 `ERR_PAYMENT_FAILED`, on every attempt, a re-take's included: "The payment could not be accepted. Nothing was served. Present this same payment once more; if it is refused, ask for a new challenge and pay with a new transaction. The payment already sent is the host's to settle or return.". The wallet's text is never in the body. Each answer carries one `PaymentLogLine` in its extensions for the host to write (`payment.wallet_rejected txid=… derivationPrefix=… derivationSuffix=… senderIdentityKey=…`; `payment.wallet_error txid=… derivationPrefix=… derivationSuffix=… senderIdentityKey=… error="<the wallet's text, escaped>"`, ending ` released=false` when the store did not release the prefix, and ` released=false releaseError="<the store's text, escaped>"` when its release failed: the payment presented again is then 409), one line each, for a person to read and not a contract to parse; the gate puts no `x-bsv-payment-satoshis-paid` on it. `VerifiedPayment::txid()` is the txid the payment's Atomic prefix names.
  - A payment presented again after the handler's wallet call ended in an error is served once: each time the handler answers `wallet_error_response`, the gate releases the prefix back to that payment's transaction (`PaymentStorage::release_derivation_prefix`, new, provided), and the same payment presented again reaches the handler once more with `VerifiedPayment::retaken` (new) set, the store answering `PrefixSpend::Retaken` (new). A re-take whose wallet call ends in an error again is released again, and the payment presented after it reaches the handler again; a re-take that is served is spent for good: the payment presented after it is 409 `ERR_PAYMENT_REPLAYED` before the handler. On a re-take the handler serves a wallet answer of accepted, also when the wallet says it already held the transaction (`isMerge: true`); on any other attempt such an answer is `not_newly_accepted_response()`. Another transaction under the released prefix stays 400 `ERR_INVALID_DERIVATION_PREFIX`; of two presentations at once one reaches the handler. Two conditions: the store answers the release and the re-take exactly (`MemoryPaymentStorage` does), and every gate that shares a wallet identity uses one store. What a host changes: a handler answers `wallet_error_response` only for its wallet call's error, before any paid work and with nothing served, and never moves that answer's extensions onto another answer; a handler reads `retaken` as above; a wallet whose answer carries no `isMerge` (bsv-rs's `InternalizeActionResult` has `accepted` alone) is read as newly accepted when `accepted` is true, and the gate's record of the prefix is then the only guard against serving one payment twice, so every gate that shares that wallet identity uses one exact store; a host's own store implements `release_derivation_prefix` and answers `Retaken` to serve the retry, or keeps the provided method, which releases nothing, and the payment presented again is 409 before the handler. A host that builds `VerifiedPayment` itself (a test) names `retaken`.
  - The gate answers 402 only to a request with no `x-bsv-payment` header.
  - The answers the reference has none for, and the members the gate adds, are listed in `docs/REFERENCE-DIFFERENCES.md`.
  - Pinned by the gate's tests (`assert_refused` holds that no refusal of a presented payment carries a challenge; `every_503_of_the_gate_is_retryable_with_retry_after`, `a_payment_member_that_is_not_canonical_base64_is_400_malformed`, `another_transaction_under_a_spent_prefix_is_400_and_the_same_payment_again_409`, `a_store_that_keeps_no_transaction_per_prefix_answers_409_for_either`, `a_root_mismatch_is_400_and_a_lookup_failure_is_503`, `no_header_service_is_a_server_fault_even_for_a_good_payment`, `a_wallet_error_answers_the_fixed_sentence_and_its_text_goes_to_the_log_alone`, `a_payment_the_wallet_did_not_take_as_new_names_its_four_members_and_one_log_line`, `a_payment_presented_again_after_its_wallet_error_is_served_once`, `a_served_retake_is_spent_for_good_after_any_number_of_wallet_errors`, `a_second_wallet_error_releases_again_and_a_third_presentation_is_served`, `another_transaction_under_a_released_prefix_is_400_and_the_payment_still_served`, `two_presentations_at_once_after_a_wallet_error_reach_the_handler_once`, `a_host_store_with_only_the_old_methods_answers_the_retry_409`, `a_release_that_fails_is_noted_in_the_wallet_errors_log_line`, `the_memory_store_releases_a_prefix_to_its_own_transaction_after_each_take`).
- The example server (`examples/axum_server.rs`) signs every answer of the routes behind its auth layer, the payment gate's 402 and refusals included, as the reference's auth middleware does; it reads `PORT`, and `EXAMPLE_HEADER_ROOTS` (`height:root_hex,…`) for a fixed list of roots in a local check. Its paid handler shows the wallet call (a stand-in wallet that holds no coins) and its three answers, and its auth layer writes each answer's `PaymentLogLine` to stderr and keeps the inner answer's extensions on the signed answer.
- `tools/reference-client/` drives the example with the reference's own client (`@bsv/sdk` 4.2.0 `AuthFetch`, a wallet that signs and needs no coins): the handshake, the 402 and its headers, a payment that is not Atomic BEEF, a prefix presented twice, a paid request. CI runs it as the job `reference-client`. Left out: anything that needs real coins.
- The BRC-104 helpers follow BRC-104 as the reference's client and middleware implement it (bsv-blockchain/ts-stack `packages/sdk/src/auth/Peer.ts` and `clients/AuthFetch.ts`, `packages/middleware/auth-express-middleware`), and build each preimage through bsv-rs's own payload (`auth::transports::HttpRequest::to_payload`, `HttpResponse::to_payload`):
  - The preimage starts with the 32-byte request ID; an absent path, search or body is written as the all-ones varint. `HttpRequestData::search` (and `build_request_payload`'s `search`) is the URL's search with its leading `?`, empty when there is none.
  - The signed lists are bsv-rs 0.9.5's: `filter_signable_headers` is `auth::transports::signed_request_headers` and `HttpResponseData::to_payload` signs `signed_response_headers`. The signed request headers are `x-bsv-*` (not `x-bsv-auth*`), `authorization` and the content type, the last as the reference's `authenticatedContentType` gives it (the media type alone, trimmed as ECMAScript trims; `multipart/form-data` whole, boundary included); bsv-rs takes as the content type any header whose name begins `content-type` (`docs/REFERENCE-DIFFERENCES.md`). The signed response headers are `x-bsv-*` (not `x-bsv-auth*`) and `authorization`. Both are lower-cased and sorted as the reference sorts them (`localeCompare`).
  - A signed header name given twice (after lower-casing) is an error: `filter_signable_headers`, `build_request_payload`, `HttpRequestData::to_payload` and `HttpResponseData::to_payload` return `bsv_rs::Result` and answer bsv-rs's `Error::AuthError` ("Authenticated request contains duplicate header: <name>"). What a host handles: a request with such a header is refused before its signature is read, as the reference's middleware refuses it, 400 `ERR_AUTH_MALFORMED`, "The authentication request is malformed."; a response whose handler gave a signed name twice is not signed, and the host answers an error of its own in its place. The example server does both: the 400 above, and for the response a line on stderr (`auth.response_not_signed error="…"`) and an unsigned 500 `ERR_SIGN`. Pinned by `the_low_line_and_the_hyphen_are_signed_as_the_key_librarys_client_signs_them`, `a_request_carrying_a_signed_header_name_twice_is_refused`, `a_response_carrying_a_signed_header_name_twice_is_not_signed` and `a_name_that_begins_content_type_is_signed_as_the_key_library_signs_it`.
  - `sign_message` and `verify_message_signature` use the protocol `[2, "auth message signature"]`. A message is signed under the key id `"<its nonce> <the peer's session nonce>"` to the session's peer; a message with no nonce has a fresh one (base64 of 32 random bytes) written to it first, for the host to send as `x-bsv-auth-nonce`. A message is verified under `"<its nonce> <this server's session nonce>"` against the session's peer, not for self; one with no nonce, or naming another identity than the session's peer, is `Ok(false)`.
  - The Axum gate's challenge names `x-bsv-payment-transports: header` (`PAYMENT_TRANSPORTS`): the reference's names for the transports the gate reads. The gate still reads its own body transport.
  - Pinned by `tests/brc104_reference.rs`: the key library's recorded request payloads (bsv-rs v0.9.3 `tests/vectors/auth_fetch_multipart_1081.json`, recorded from the reference's `AuthFetch`, copied byte for byte) are rebuilt by the helpers; a request sent by bsv-rs's `AuthFetch` verifies at `verify_message_signature`, and an answer the helpers build and sign verifies at that `AuthFetch`.
- A payment whose BEEF holds a check the reader judges against the chain's tip (a spend of a proven coinbase's output, in either order of the entries and under an Atomic prefix alike; an unproven time-locked transaction) asks the host's `HeaderService::mining_tip` once, before the reader takes the bytes that need it. A host that names its tip has the payment judged: a coinbase output spent at least 100 blocks deep verifies, a younger one is the payer's `SpendRefused` with `SpendRefusal::PrematureCoinbase`. A host that names none (`Ok(None)`, the provided answer) has it not judged: `Unverifiable(UnverifiableReason::MiningTipNotNamed { offset, txid, input, check })`, a decline (`is_decline()`), "Not judged: transaction {txid} input {input} spends a coinbase output, whose maturity is judged by its depth below the chain's tip, and this host names no mining tip: a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins." The gate answers it 422 `ERR_PAYMENT_NOT_JUDGED`. A tip the host's service cannot answer (`Err`) is `MiningContextUnavailable`, the server's own condition, the gate's 503 `ERR_HEADER_SERVICE_UNAVAILABLE`. A payment with no such check never asks the tip. Pinned by `a_coinbase_spend_at_a_host_naming_its_tip_is_judged_whichever_is_written_first`, `a_coinbase_spend_under_100_blocks_deep_is_the_payers_premature_spend`, `a_coinbase_spend_at_a_host_naming_no_tip_is_not_judged_here`, `a_tip_the_host_cannot_answer_is_the_servers_own_condition`, `a_payment_spending_no_coinbase_never_asks_the_tip`, `a_time_locked_payment_is_judged_by_a_named_tip_and_not_judged_without_one`, and the gate's `a_coinbase_spend_at_a_host_naming_its_tip_is_judged_and_served`, `a_coinbase_spend_at_a_host_naming_no_tip_is_422_not_judged_never_503` and `a_time_lock_is_503_when_the_tip_cannot_be_read_and_422_when_none_is_named`.
- A sender identity key in the reference's lenient spellings (uncompressed, hybrid `06`/`07`, odd-length hex) is read by bsv-rs 0.9's `PublicKey::from_hex` as the point it names: the gate's identity check takes it and `brc29_locking_script` derives the same script as for the compressed key. Pinned by `a_sender_key_in_a_lenient_form_derives_the_compressed_keys_script`.
- Tests build their fixtures through bsv-rs 0.9's `Txid`, the transaction's doors (`inputs_mut`, `outputs`, `set_version`) and the BEEF writers' `Result`. The 22 BRC-29 vectors are unchanged.

### For a host deploying across the 0.6 and 0.7 lines (bsv-rs 0.8 and 0.9)

- This crate's derivation prefix is an HMAC tag, not a nonce helper's value: 48 bytes, 16 random bytes and the whole 32-byte HMAC of them made with the server wallet's `create_hmac` under the protocol `[2, "server hmac"]`, the key id the base64 of the random bytes, counterparty self (`payment::create_derivation_prefix`), checked with `verify_hmac` (`payment::verify_derivation_prefix`). The Axum gate also records each prefix it issues and consumes it once, within its window (`DEFAULT_PREFIX_TTL_SECONDS`, one hour, or the window a host names with `PaymentGate::with_prefix_store`).
- bsv-rs 0.9 keys the HMAC with the minimal-length key, so a tag differs from the 0.8 line's about once in 256 keys. Measured in one binary linking both lines, one server key, 20,000 prefixes each way: of the prefixes 0.7.0 issues, 0.6.7 (bsv-rs 0.8.17) refuses 67 of 20,000; of the prefixes 0.6.7 issues, 0.7.0 refuses 0 of 20,000. A 32-byte prefix, the shape a release before 0.6.6 issued, is checked by recomputing its tag: 0.7.0 refuses 77 of 20,000 of those issued on bsv-rs 0.8.17.
- At the swap (0.6 to 0.7): every 48-byte prefix the old line issued still verifies. A prefix the gate's in-process store held is gone with the process, as at any restart: its payer is answered 409 `ERR_PAYMENT_REPLAYED` and asks for a new challenge. A host whose instances share one store moves them together, or holds the store across the move.
- At a rollback (0.7 to 0.6): about 1 in 300 prefixes the new line issued and not yet paid is refused by the old line, 400 `ERR_INVALID_DERIVATION_PREFIX`, and the client asks again. Roll back once the prefix window has passed since the new line's last challenge, or accept those refusals.
- A host that matches `UnverifiableReason` with a catch-all arm answers this release's new reasons (`SubjectNotLast`, `SubjectNotDetermined`, `MiningTipNotNamed`) as that arm answers them; to answer them in this crate's words, it adds their arms ahead of the catch-all (400 `ERR_SUBJECT_NOT_LAST` and `ERR_SUBJECT_NOT_DETERMINED`), and reads `is_decline()` ahead of its other arms (the gate's 422 `ERR_PAYMENT_NOT_JUDGED`). `PaymentVerdict`'s six words are unchanged and stay exhaustive.
- A host that builds its BRC-104 layer on this crate's helpers passes `HttpRequestData::search` with its leading `?` (the URL's search, empty when there is none), sends the nonce `sign_message` names as the answer's `x-bsv-auth-nonce`, and signs its handshake's initial response under `[2, "auth message signature"]` (the example does all three). Its peers verify with this release's preimages, key ids and protocol, the reference's: a peer that signs or verifies with the layout of the 0.6 line's helpers no longer verifies against a host on 0.7, and the two are moved together.
- A host that knows the chain's tip implements `HeaderService::mining_tip` to have coinbase spends and time-locked payments judged; one that does not leaves the provided method, and such a payment is answered 422 `ERR_PAYMENT_NOT_JUDGED`. A host that matches `UnverifiableReason` itself reads `is_decline()` (true for `MiningTipNotNamed`) ahead of `is_server_side()`.
- The answers of bsv-rs that change between its 0.8 and 0.9 lines with no compile error are listed on its migration page: https://github.com/Calhooon/bsv-rs/blob/v0.9.5/docs/MIGRATION-0.9.md (tables 4 and 5).

## [0.6.7] - 2026-11-28

- bsv-rs floor 0.8.15 (`bsv-rs = "0.8.15"` by caret, from `"0.8.12"`; the features unchanged: `auth`, `wallet`, `transaction`): a caller's lock can no longer hold this crate on a bsv-rs below 0.8.15. No code change in this crate, no wire change.
- bsv-rs 0.8.15 is the patched version named by six published bsv-rs advisories: GHSA-f2rq-878r-pgxv, GHSA-jx5m-j63r-7fgw, GHSA-pfv3-7r7f-mhgh, GHSA-jjhc-7hvh-c3hm, GHSA-mp9c-g2q9-q3qw and GHSA-jgrp-wvcx-vxf3. The floor also passes 0.8.13 and 0.8.14, the patched versions named by the published advisories GHSA-j4w5-4g84-q3f4 (0.8.13) and GHSA-wh67-gjx6-4qqh, GHSA-56fp-4337-6vfh, GHSA-7vx5-cf5p-5c48, GHSA-33px-hj7f-4cpj, GHSA-63w6-rpmj-r9gg, GHSA-grrj-gwrr-v7r3, GHSA-mqr8-3gvc-hhg3, GHSA-43mf-m7fg-m74w, GHSA-fm3p-cmwv-rf6h and GHSA-4gp5-q4cj-4qjf (0.8.14).
- Words only, in the README and two module docs (`payment_core`, `axum_layer`): the sentence on the payment figure now reads "The figure is provisional: it is read again at each bsv-rs pin of this crate and raised to the door's natural figure when a pin allows it." The payment figure (614,400 bytes) was read again at this pin and stays as it is.
- No test and no fixture changes; the 22 BRC-29 vectors are unchanged.

## [0.6.6] - 2026-11-28

- The derivation prefix this crate issues (`create_derivation_prefix`, the Axum gate's 402 challenge) is now the 48-byte nonce of the reference's shape, base64: 16 random bytes and the whole 32-byte HMAC of them, made with the wallet's `create_hmac` under the protocol `[2, "server hmac"]`, the key id the base64 of the random bytes, counterparty self. `verify_derivation_prefix` checks a 48-byte prefix with the wallet's `verify_hmac` on the whole tag, under the same protocol, key id and counterparty; a mismatch is `false`.
- The reference: MATCH in shape and protocol. bsv-blockchain/ts-stack@57c5f13055b555b83c1ef368fff3650abd21b6ef `packages/sdk/src/auth/utils/createNonce.ts:27-42` (16 random bytes, `[2, 'server hmac']` at `:31`, the 32-byte tag at `:38-42`) and `verifyNonce.ts:58-75` (48 bytes at `:58`, `verifyHmac` at `:66-75`). The key id here is the base64 of the random bytes, where the reference's is their UTF-8 reading (`createNonce.ts:32`); a host checks only the prefixes it issued, and the payer uses the prefix as text, so the payer's side is unchanged.
- A 32-byte prefix, the shape issued by releases up to 0.6.5 (16 random bytes and the first 16 bytes of their HMAC under `[0, "server hmac"]`), is still accepted: it is checked as before, its 16 bytes compared in constant time with `subtle`'s `ConstantTimeEq` (`subtle = "2.5"`, already in the tree through bsv-rs, is now a direct dependency). This path is kept for values already issued and will stop being accepted in a later release. A host should run this release for longer than a prefix's lifetime (the prefix store's TTL: one hour by default, `DEFAULT_PREFIX_TTL_SECONDS`, or the TTL given to `PaymentGate::with_prefix_store`) before taking that later one.
- Unchanged: the header and body fields that carry the prefix, its window, the replay store (a prefix of either shape is recorded and consumed by its text), and the answers: a prefix of any other length, not this server's, or with a byte changed is 400 `ERR_INVALID_DERIVATION_PREFIX`; one the store never recorded, past its window, or already paid is 402 `ERR_INVALID_DERIVATION_PREFIX` with a fresh challenge. No public item is added, removed, or changed in signature.
- Tests: `payment::tests` pins both shapes (a prefix this release issues is 48 bytes, verifies, and its tag is the level-2 `server hmac` HMAC; a 32-byte prefix built as 0.6.5 built it verifies; either with any byte changed, under another server key, or under another protocol level is refused; every other length from 0 to 96 bytes is refused); `tests/axum_payment.rs` drives both shapes through the gate (served once and refused when paid again, refused unrecorded and past its window, 400 for a foreign, changed, or other-length prefix) and checks that a challenge carries a 48-byte prefix. The 22 BRC-29 vectors are unchanged: they carry a static prefix, not an issued one.

## [0.6.5] - 2026-11-28

- The Axum gate reads at most `DEFAULT_PAYMENT_BYTES_LIMIT` bytes of a payment (614,400, 600 KiB), in the `x-bsv-payment` header (counted from the base64 text's length and trailing `=` before any of it is decoded, whatever that length and whether or not the text is base64) or the request body (read to its end, at most the figure, and stopped at one byte past it), or the figure a host names with `PaymentGate::with_payment_bytes_limit(bytes)`. A larger payment is refused before any of it is parsed or verified: HTTP 413 with the JSON body `code` `ERR_PAYMENT_SIZE`, `budget` (the figure in force), `size` (where the gate knows it) and `description`, one of: "Not judged: this payment is {size} bytes, and this host reads at most {budget} bytes of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins. If this payment's size is unconfirmed ancestry, it will be smaller after the next block." / "Not judged: this payment is more than {budget} bytes, the most this host reads of a payment: a bound of this host, not a rule of the chain, and no verdict on the payment. Pay with other coins. If this payment's size is unconfirmed ancestry, it will be smaller after the next block." The bound is on the payment's bytes alone: a request whose payment travels in the header keeps its body, of any length.
- An ordinary payment is about a kilobyte (in 727 real payments the median was 1.2 KB and the largest 434 KB); a host that must read a larger payment names its figure. A host is memory-limited. The figure is provisional: it is read again at this crate's next bsv-rs pin and raised to the door's natural figure then.
- The reference's payment middleware names 4 MiB as the limit on the payment part of a multipart body, a transport it leaves off by default (`enableMultipart = false`), and answers a larger part 413 with `ERR_MALFORMED_PAYMENT` (bsv-blockchain/ts-stack@57c5f13055b555b83c1ef368fff3650abd21b6ef `packages/middleware/payment-express-middleware/src/index.ts:366`, `:368`, `:268-273`). The status here matches; the code differs on purpose (a payment not judged is not malformed); the default here is lower.
- New public items, all additive: `DEFAULT_PAYMENT_BYTES_LIMIT` and `ERR_PAYMENT_SIZE` (in `payment_core`, re-exported at the crate root, from `payment` and from `axum_layer`), `UnverifiableReason::SizeNotJudged { size, budget }` (an enum that takes a new reason in a minor release), `UnverifiableReason::is_size_decline()`, `UnverifiableReason::size_decline_body()` and `PaymentGate::with_payment_bytes_limit`. The verifiers (`verify_payment`, `verify_payment_async` and the output-only check) are unchanged and carry no bound; each one's doc, and `parse_payment_header`'s, says it reads bytes of any size and the caller bounds what it hands over. The gate calls `verify_payment` with the bytes it read.
- The crate writes no log. Each 413 `ERR_PAYMENT_SIZE` carries its `UnverifiableReason::SizeNotJudged` in the response's extensions, so a layer around the gate counts it with one line: `payment.not_judged code=ERR_PAYMENT_SIZE resource=Size size=<bytes or none> budget=<bytes> payer=<identity key>` (the `axum_layer` module doc).
- The gate answers no header service (500 `ERR_SERVER_MISCONFIGURED`) before it reads the payment, in either transport.

## [0.6.4] - 2026-11-17

- bsv-rs floor 0.8.12 (`bsv-rs = "0.8.12"` by caret, from `"0.8.11"`; the features unchanged: `auth`, `wallet`, `transaction`): a caller's lock can no longer hold this crate on a bsv-rs below 0.8.12. No source change in this crate, no wire change.
- The advisory the floor closes: GHSA-33fm-jcm5-4m3m (0.8.12), a heap bound on BEEF linking (`BeefLinkLimits::max_link_heap_bytes`, default 56 MiB) beside the wire bound. This crate links no BEEF (`from_beef`, `find_atomic_transaction`: 0 calls); its payment door reads through the streaming reader (`verify_stream`, `verify_stream_async`), which 0.8.12 leaves unchanged, so no verdict of this crate moves.

## [0.6.3] - 2026-11-17

- bsv-rs floor 0.8.11 (`bsv-rs = "0.8.11"` by caret, from `"0.8.0"`; the features unchanged: `auth`, `wallet`, `transaction`): a caller's lock can no longer hold this crate on a bsv-rs below 0.8.11. No source change in this crate, no wire change.
- The advisories the floor closes in the bsv-rs code this crate compiles (`primitives`, `script`, `block`, `transaction`, `wallet`, `messages`, `auth`): GHSA-j8hr-pjhm-6h27 (0.8.5), GHSA-9c8r-76f3-m426 and GHSA-84xq-3662-pvx5 (0.8.6), GHSA-cwxv-4866-5gq2 (0.8.7), GHSA-gg5p-wgff-v3hr (0.8.8), GHSA-fr33-7jw7-mwwh, GHSA-h4m7-c6p8-725m, GHSA-vmgj-w2jr-c52x, GHSA-x3m6-jp5x-236c, GHSA-crr5-gh8p-q2h2 and GHSA-qhj8-j8mj-9cgc (0.8.10), GHSA-gvmh-f5gf-5vjj, GHSA-cgp9-rj5h-jxw6 and GHSA-67vc-6c8g-7x48 (0.8.11). The KVStore and registry advisories (GHSA-mj2m-jxgv-r446, GHSA-4mcm-g5xq-jv3r, GHSA-89w7-x33x-6m9c, GHSA-w6jf-m9c7-6599) are in features this crate does not compile.
- The payment door's streaming reader (`verify_stream`, `verify_stream_async`) now runs the node's pay-to-script-hash step and judges a coin proven below mainnet's Genesis height by its era as well (GHSA-fr33-7jw7-mwwh, GHSA-h4m7-c6p8-725m): a payment whose ancestry spends such a coin in a way the node refuses is `Unverifiable(SpendRefused)` where it was `Verified`. bsv-rs's migration steps 7 and 8 ask nothing of this crate.
- `Transaction::from_ef` / `from_hex_ef` (GHSA-82g9-h6jw-r99f, no patched version): 0 calls in this crate (`src`, `tests`, `examples`). The crate links no BEEF (`from_beef`, `find_atomic_transaction`: 0 calls) and reads no auth payload with `from_payload` (0 calls).

## [0.6.2] - 2026-10-22

- bsv-rs ^0.8 (`bsv-rs = "0.8.0"` by caret; 0.8.1 resolves): the atomic rule judged on the subject's graph (BRC-95; the owner's ruling of 2026-10-22), `Error` non_exhaustive, the typed `WalletBusy`; no source change in this crate, no wire change.
- Breaking by the dependency: the re-exported bsv-rs types and `From<bsv_rs::Error>` now come from bsv-rs 0.8; a host matching on `bsv_rs::Error` adds a wildcard arm.
- `the_output_check_reads_the_declared_atomic_subject` re-read under the rule: its retained descendant is framed by hand (0.8.1's `to_binary_atomic` writes the subject's closure) and refused as `UnrelatedTransaction` at its offset, the headers carrying the BUMP's root; the module's order of checks names the graph rule (a doc sentence; no code change); the flat-memory witness's per-link ceiling 192 to 228 B, the index's input txids per link (measured 206.6 B).

## [0.6.1] - 2026-10-19

- The Axum gate refuses a reused derivation prefix (BRC-105: "each `derivationPrefix` can only be used once"; rule M14 of the stack's messaging charter, the owner's ruling of 2026-10-19). Each prefix a 402 issues is recorded with `PaymentStorage::store_derivation_prefix` for the store's TTL, and `consume_derivation_prefix` claims it when a payment under it is verified, before the handler runs. A second payment under the same prefix, whatever its transaction, a prefix past its window, and an HMAC-valid prefix the store never recorded are refused 402 `ERR_INVALID_DERIVATION_PREFIX` with a fresh challenge; the handler (the wallet's caller) is not reached. A store fault is 503 `ERR_PAYMENT_UNAVAILABLE`. The reference keys replay by the txid and serves the second payment: that is the divergence, witnessed by `a_prefix_paid_with_a_second_transaction_is_refused_and_the_wallet_called_once`.
- `PaymentGate::new` keeps its signature and keeps prefixes in `MemoryPaymentStorage` (new) for `DEFAULT_PREFIX_TTL_SECONDS` (3600); `PaymentGate::with_prefix_store(store, ttl_seconds)` supplies a shared store. A server of several instances behind one door must share one store, or a prefix issued by one instance is refused by another.

## [0.6.0] - 2026-10-18

- bsv-rs 0.7.0, declared by caret (`bsv-rs = "0.7.0"`). Its default signing digest is the node's: the dispatch (BIP143 for a type with `SIGHASH_FORKID` and without `SIGHASH_CHRONICLE`, the original digest otherwise), the `SIGHASH_SINGLE` sentinel, and an explicit scriptCode. The crate compiled and every test passed unchanged; no source change was needed.
- The payment door's spends are judged by bsv-rs's interpreter, so the digest it verifies against is that dispatch. `the_door_verifies_against_the_sdks_dispatched_signing_digest` pins it: a P2PKH spend signed through `SigningContext` verifies under `ALL|FORKID` and `ALL|FORKID|CHRONICLE`, and a `ALL|FORKID|CHRONICLE` signature over the BIP143 digest (what bsv-rs 0.6.1's context signed) is refused as `SpendRefused { why: Script(_) }`.
- The 22 BRC-29 conformance vectors pass unchanged; no verdict moved.
- Breaking: the re-exported bsv-rs types (`Kind`, `Reason`, `AsyncByteSource`, `MiningCheck`, `SpendRefusal`) and `From<bsv_rs::Error>` now come from bsv-rs 0.7.0, a new compatibility line under cargo; a consumer moves bsv-rs and this crate together.

## [0.5.0] - 2026-10-15

- bsv-rs 0.6.0, declared by caret (`bsv-rs = "0.6.0"`), is the home of the varint: every BRC-104 payload length and status is written by `bsv_rs::primitives::to_var_int`. The payload bytes are unchanged for every value the transport writes.
- Breaking: `transport::write_varint` is removed; call `bsv_rs::primitives::to_var_int` (it takes a `u64`; the removed function wrote `[0]` for a negative value, which no payload field can be).
- Breaking: the re-exported bsv-rs types (`Kind`, `Reason`, `AsyncByteSource`, `MiningCheck`, `SpendRefusal`) and `From<bsv_rs::Error>` now come from bsv-rs 0.6.0, a new compatibility line under cargo; a consumer moves bsv-rs and this crate together.
- The stack's template `deny.toml` is adopted byte for byte: the crypto crates banned outside bsv-rs, advisories, licenses and sources, checked by `cargo deny check`.
- The tests' own varint helpers and one hand-written BUMP height use bsv-rs's `to_var_int` too.

## [0.4.4] - 2026-10-12

- State the flat-memory witness as a measured per-link band and equal-count body flatness, retaining the output-check and SDK-overhead checks.

- Preserve the SDK's missing mining context decline as `Unverifiable(MiningContextUnavailable)` with its offset, transaction, input and check. It is a server integration fault (503 at the Axum door), never invalid bytes or an accepted payment. The existing header adapter supplies no mining tip; non-final time locks and coinbase spends requiring that context fail closed.
- Replay all 22 canonical payment cases through Axum with synthetic issued-challenge fixtures, retaining their amounts, output order and header-answer classes.

- Declare `bsv-rs = "0.5.0"` by caret in the published libraries. The update loop can deliver compatible SDK patches to consumers without another library release; deployables keep their exact pins and committed locks.
- Resolve bsv-rs 0.5.0, including its streaming mining checks. Stored BEEF and old BSC1 cursors require the SDK's revalidation or restart rules; no stored-data migration is performed here.

## [Unreleased]

## [0.4.3] - 2026-10-12

The release of 0.4.2 never published (its release run failed on the heap-peak fixture that #9 fixed, and a `v*` tag cannot be deleted under the repository's rules); 0.4.3 is the same re-pin plus that test fix.

## [0.4.2] - 2026-10-12 (not published)

bsv-rs 0.4.5 (the lone leaf at offset 0 only; the LOCAL work bound inside one input's script); no behavior change under the defaults. The L2 re-pin of bsv-stack-lean item 2.

- bsv-rs 0.4.5: the lone leaf at offset 0 only; the LOCAL work bound; no behavior change under the defaults.

## [0.4.1] - 2026-10-09

- bsv-rs 0.4.1: a transaction with no input is invalid bytes. Under
  `verify_payment` an unproven one is now the reader's refusal,
  `Unverifiable(InvalidBeef { kind: NoInputs, .. })` at the transaction's
  leading byte, before the door's own `NoProof`, which stays beneath it.
  `verify_payment_output_only` reads a BEEF through the same reader and
  refuses the same bytes at the same offset, where 0.4.0 judged the output.
  No other behavior changes: the 22 vectors, `payment_limits` and the Axum
  tests are unchanged. The unit tests' synthetic roots take the coinbase's
  one input (the null outpoint); the one transaction with no input is built
  in the refusal test. (bsv-stack-lean #58, #59.)

## [0.4.0] - 2026-10-09

The payment door reads a BEEF of any size. The posture, as a rule: a valid
BEEF is never refused for its size or its counts; a refusal is for invalid
bytes only, and names them. It is the owner's ruling of 2026-10-09 and the
charter `docs/charters/beef-of-any-size.md` of the stack review repository
(bsv-stack-lean; this release is its lane NL-5). The limits 0.2.2 added
(P0-5d) and 0.3.0 carried were the fix of their hour; they refused valid
payments by a number, and they go.

### Removed (breaking)

- `MAX_PAYMENT_BYTES` (4 MiB), `MAX_PAYMENT_BEEF_TXS` (128),
  `MAX_PAYMENT_BEEF_BUMPS` (32) and `PAYMENT_BEEF_LIMITS`; the verifiers
  `verify_payment_with_limits` and `verify_payment_output_only_with_limits`
  (0.2.2's `verify_payment_output_with_limits` under its 0.3.0 names;
  `verify_payment_output` itself left in 0.3.0). The crate exports no bound.
- The reasons `PaymentTooLarge`, `BeefTransactionsExceeded` and
  `BeefBumpsExceeded` of `UnverifiableReason`: nothing is refused for a
  size or a count. `IncompleteBeef` and `OutputWithoutAmount` also go:
  the first is now the reader's own refusal, with its offset and kind;
  the second cannot arise from bytes.
- `PaymentToVerify::transaction`: the payment's bytes are a source handed to
  the verifier, not a slice held in the struct.

### Changed (breaking)

- `verify_payment(payment, transaction, header_service)` takes the payment
  as a byte source (`transaction: impl std::io::Read`; a slice is one:
  `&beef[..]`) and returns `std::io::Result<PaymentVerdict>`. It reads the
  source once through `verify_stream` of bsv-rs 0.4.0 and holds one element
  of the BEEF and the reader's index. `Err` is the source's failure: it says
  nothing about the payment and is never an acceptance. The six words of
  `PaymentVerdict` are unchanged.
- `verify_payment_output_only(payment, transaction)` takes the same source
  and returns `std::io::Result<PaymentVerdict>`; it cuts a BEEF into its
  elements as it reads and keeps no index. A raw transaction is read whole
  (it is one element).
- The order of checks of the full check: no header service; the BEEF's own
  validity by the streaming reader, at the soonest fault in stream order;
  the subject's output (`WrongScript`, then `Underpaid`); a proof exists;
  each root against the header service, lowest height first; `Verified`.
  0.3.0 judged the output before the BEEF's structure: a payment with both
  a wrong output and an invalid BEEF was `WrongScript` or `Underpaid` and is
  now `Unverifiable`. No header is asked before the output is judged, as
  before.
- The full check runs the scripts. An unproven transaction's inputs are
  executed against the parent outputs the BEEF carries, and a transaction
  may not create value: `Unverifiable(SpendRefused { .. })`. 0.3.0 checked
  the structure alone (`Beef::verify_valid`).
- An Atomic BEEF is held to the reader's rule: the subject is the last raw
  transaction and every other transaction is spent by a later one
  (`InvalidBeef` with `SubjectMissing` or `UnrelatedTransaction`). 0.3.0
  read past a retained descendant. The output-only check still reads the
  named subject wherever it is.
- An unproven transaction with no input is `Unverifiable(NoProof)` under
  the full check: the reader holds an unproven transaction by its inputs,
  and one with no input has nothing proven beneath it.
- A raw transaction under the full check is `InvalidBeef` (`BadVersion` at
  offset 0), where 0.3.0 judged its output and then answered `NoProof`.
- A source of fewer than four bytes, or one that does not lead with a BEEF
  version word, is read by the output-only check as a raw transaction; a
  source that leads with one is a BEEF and is refused as one.

### Added

- `UnverifiableReason::InvalidBeef { offset, kind, reason }`: the stream
  offset of the invalid byte and one of the streaming reader's eighteen
  kinds (`Kind`, `Reason`, re-exported from bsv-rs; the Lean definition
  `BeefOfAnySize`). `SpendRefused { offset, txid, input, why }`
  (`SpendRefusal`, re-exported). `NoTransaction` (a BEEF with no raw
  transaction). All three are on the payer's side (`is_server_side()` is
  false; 400 in the Axum layer). No reason is a size or a count.
- `verify_payment_async` and `verify_payment_output_only_async`: the same
  checks over an `AsyncByteSource` (the trait bsv-rs 0.4.0 ships,
  re-exported), for a request body or an object store's body stream, on
  `wasm32-unknown-unknown` as on native.
- `axum_layer`: the body transport. A request whose `x-bsv-payment` header
  names `derivationPrefix` and `derivationSuffix` and no `transaction` pays
  with its body, the BEEF's bytes as they are; the gate streams the body
  frame by frame through `verify_payment_async`, stops reading at the
  soonest invalid byte, and refuses nothing for its size. The challenge
  names both transports (`x-bsv-payment-transports: header,body`,
  `PAYMENT_TRANSPORTS`). The header transport is unchanged. The body
  transport is this crate's own: the reference middleware has the header
  alone. The gate keeps the bytes it read for the handler
  (`VerifiedPayment::transaction`), whose request body is then empty.

### Tests

- `tests/payment_limits.rs`: 0.2.2's boundary witnesses inverted (a valid
  payment over 4 MiB, of 129 and 1,000 transactions, of 33 and 200 BUMPs is
  `Verified`; a malformed one is refused with its offset and kind; the
  sources name no bound).
- `tests/payment_flat_memory.rs`: a payment of 100,000 unproven
  transactions under one proven parent, read from a source that writes
  itself: the output check's peak heap is the same at 1,000, 10,000 and
  100,000 links, and the full check's is the SDK reader's plus a constant.
- `tests/payment_deep_chain.rs`: the same readings, timed.
- The BRC-29 vectors: the canonical file at 22 cases (the two no-root cases
  of 2026-10-09), 22 exact; the runner holds each verdict to its HTTP class
  by the reason's side, and a payer-side reason carries no fields.

### Dependencies

- `bsv-rs` 0.4.0 (was 0.3.35): the streaming BEEF reader.

### Upgrade

- `verify_payment(&PaymentToVerify { transaction: &beef, .. }, headers).await`
  becomes `verify_payment(&PaymentToVerify { .. }, &beef[..], headers).await?`;
  the output-only check likewise. A host holding a body stream implements
  `AsyncByteSource` over it and calls `verify_payment_async`.
- Delete any use of the four constants and the `_with_limits` verifiers; a
  host that wants a transport budget sets it on its transport.
- A match on `UnverifiableReason` drops the five removed reasons; the enum
  is non-exhaustive, so the catch-all arm it already carries takes the new
  ones.
- 0.3.0 is not yanked.

## [0.3.0] - 2026-10-09

### Changed (breaking)

- The payment surface answers in six words. `verify_payment` returns a
  `PaymentVerdict`: `Verified { satoshis }`, `Underpaid { paid, required }`,
  `WrongScript { expected, actual }`, `NoHeaderService`,
  `RootMismatch { height, merkle_root }` or `Unverifiable(UnverifiableReason)`.
  It takes a `PaymentToVerify` and the header service as a trait
  (`Option<&dyn HeaderService>`, `merkle_root_at(height)`); `None` is
  `NoHeaderService`, a server fault, before the payment is read. A header
  lookup that cannot answer is `Unverifiable` (fail closed), never an accept.
- `verify_payment_output`, `verify_payment_output_with_limits` and
  `PaymentOutputError` are removed: one implementation, in `payment_core`.
  Callers move to `verify_payment` (with a header service) or, by name, to
  `verify_payment_output_only` (the output check without SPV); the `_with_limits`
  forms of both take a caller's byte and `BeefLimits` budgets.
  `ScriptMismatch` is the word `WrongScript`, now carrying both scripts.
- `brc29_locking_script` returns `Result<Vec<u8>, UnverifiableReason>`
  (`KeyDerivation`) in place of `AuthError`.
- Plain BEEF (V1, V2) is read as well as Atomic BEEF; the subject is the Atomic
  BEEF's named transaction, else the last. A raw transaction is read by the
  output-only check and is `Unverifiable(NoProof)` under `verify_payment`.
- `UnverifiableReason` and `AuthError` are `#[non_exhaustive]`. Why: 0.2.2
  added three variants (`PaymentTooLarge`, `BeefTransactionsExceeded`,
  `BeefBumpsExceeded`) to the exhaustive `PaymentOutputError`, which broke
  exhaustive matches on a patch version. Those three are now reasons of
  `Unverifiable`, with the same fields and text, and a reason added later is a
  minor release, not a break: match these two enums with a catch-all arm. The
  six words of `PaymentVerdict` are the contract and stay exhaustive.

### Added

- `payment_core`: `PaymentVerdict`, `UnverifiableReason` (`is_server_side`),
  `HeaderService`, `HeaderLookupError`, `PaymentToVerify`, `verify_payment`,
  `verify_payment_with_limits`, `verify_payment_output_only`,
  `verify_payment_output_only_with_limits`, `header_service_url`. The module
  names no axum, tokio or reqwest type (`tests/core_boundary.rs`).
- Feature `axum`: `axum_layer` with `PaymentGate`, `require_payment` and the
  `VerifiedPayment` extractor for Axum 0.8. The example needs the feature:
  `cargo run --features axum --example axum_server`. The feature builds on
  its own (axum without default features, `json` named) and for
  `wasm32-unknown-unknown`.
- `tests/conformance_brc29.rs` runs the BRC-29 payment conformance vectors,
  20 of 20 exact, from a byte-pinned copy under `tests/vectors/`; the gate's
  `vectors` job runs it.

### Unchanged

- The 0.2.2 limits: 4 MiB, 128 BEEF transactions, 32 BUMPs
  (`MAX_PAYMENT_BYTES`, `MAX_PAYMENT_BEEF_TXS`, `MAX_PAYMENT_BEEF_BUMPS`,
  `PAYMENT_BEEF_LIMITS`, still exported from the crate root and `payment`).
  They bound the bytes before either format is parsed and the counts before
  the entries are read; the six words are the verdict after that.
- 0.2.2 stays published; nothing is yanked. Existing stored payments are
  unchanged.

## [0.2.2] - 2026-10-08

### Added

- Named payment parser budgets: 4 MiB, 128 BEEF transactions and 32 BUMPs;
  `PAYMENT_BEEF_LIMITS` combines them. These are configurable door policies.
- `verify_payment_output_with_limits` for callers with their own byte and
  `BeefLimits` budgets; the original function keeps its signature.
- `PaymentTooLarge`, `BeefTransactionsExceeded` and `BeefBumpsExceeded` payment
  errors, each carrying the offending count and bound.

### Changed

- Refuse oversized payments before parsing. Parse Atomic BEEF with
  `Beef::from_binary_with_limits`, then extract its declared subject with
  `Beef::find_atomic_transaction`. Requires bsv-rs 0.3.35 (the dependency line says so).
- `PaymentOutputError` was exhaustive in 0.2.1. The added variants break
  downstream exhaustive matches: handle them or add a catch-all arm. Released
  as 0.2.2 under the owner's 0.3.35 precedent (bsv-stack-lean #57): every
  caller pins the 0.2 line and a 0.3.0 would reach none of them by
  `cargo update`; the migration is one catch-all arm or the three new arms.
- Existing stored payments are unchanged. Callers must bound transport reads
  before decoding; payments above their parser budgets are refused on recheck.
