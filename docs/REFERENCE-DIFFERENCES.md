# Where the Axum gate's answers differ from the reference

The reference is the open-source payment middleware of bsv-blockchain/ts-stack
at 57c5f13055b555b83c1ef368fff3650abd21b6ef,
`packages/middleware/payment-express-middleware/src/index.ts`. For every
situation the reference answers, the gate (`axum_layer::require_payment`)
answers the same status and the same code, except in the situations the
table below lists with an answer of the reference's own. This page lists
those, the answers the reference has none for, and the members the gate adds
to a body or a response.

| Situation | The reference's | Ours | The reason |
|---|---|---|---|
| A payment whose output 0 pays another key than the server's BRC-29 key for the remittance | No check of its own: its wallet's `internalizeAction` refuses it, 400 `ERR_PAYMENT_FAILED` (`index.ts:348-351`) | 400 `ERR_INVALID_PAYMENT`, the prefix kept | The gate checks the script before any wallet sees the payment; the status is the reference's. |
| A payment whose scripts, structure or merkle roots fail | No check of its own: its wallet refuses it, 400 `ERR_PAYMENT_FAILED` | 400 `ERR_INVALID_PAYMENT`, the prefix kept | The gate verifies the BEEF itself before the handler; the status is the reference's. |
| A spend this host declines at a bound of its own (a script memory budget; a coinbase or time lock judged against a tip the host does not name) | None | 422 `ERR_PAYMENT_NOT_JUDGED` | No verdict on the payment, and not the payer's fault: a client must not read it as a refusal of the payment. |
| The header service cannot answer (a root, the mining tip) | None (the wallet does this work) | 503 `ERR_HEADER_SERVICE_UNAVAILABLE`, `retryable: true`, `Retry-After: 5`, the prefix kept | A fault of the server's own service; the same payment succeeds when it answers. |
| No header service configured | None | 500 `ERR_PAYMENT_INTERNAL` | A fault of the server's own, answered before the payment is read. |
| A payment larger than the host's figure (the header or body transport) | No bound on the header (the HTTP server's); 413 `ERR_MALFORMED_PAYMENT` for a multipart part over 4 MiB (`index.ts:267-273`) | 413 `ERR_PAYMENT_SIZE`, with `budget` and `size` | The gate does not read the multipart transport; its own bound on the header and body is a decline, not a malformed payment. The reference's client reads a 413 as `ERR_PAYMENT_SIZE`. |
| A body cut off in flight (the body transport) | None (no body transport) | 400 `ERR_INVALID_PAYMENT` | The body transport is this crate's own. |
| An `x-bsv-payment` header that names no `transaction` | 400 `ERR_MALFORMED_PAYMENT` (`index.ts:88-96`) | The request body is the transaction (the body transport) | The body transport is this crate's own: a payment a header cannot carry. |
| The same payment presented again | 409 `ERR_PAYMENT_REPLAYED` from the wallet's answer or the replay store, after the wallet is called (`index.ts:306-308`, `:333-335`) | 409 `ERR_PAYMENT_REPLAYED`, "This payment was already used.", before the handler | The same status and code; the gate's record of the prefix answers it first. |
| Another transaction under a prefix already spent | No record per prefix: the new transaction goes to the wallet and, newly accepted, is served (`index.ts:458-494`) | 400 `ERR_INVALID_DERIVATION_PREFIX` before the handler, where the store keeps the transaction each prefix was spent by (`PaymentStorage::spend_derivation_prefix`; `MemoryPaymentStorage` does); 409 `ERR_PAYMENT_REPLAYED` at a store that keeps none | BRC-105: each prefix pays once. This payment was not taken; its payer asks for a new challenge. |
| A prefix past its window, or never recorded by the gate's store | Prefixes are checked by their HMAC alone and have no window | 409 `ERR_PAYMENT_REPLAYED` | The gate records each prefix it issues for its window and pays it once. |
| The same payment presented again after the handler's wallet call ended in an error | The middleware calls the wallet again: served when it newly accepts the payment; 409 `ERR_PAYMENT_REPLAYED` when it says it already held it, `accepted: true, isMerge: true` (`index.ts:166-175`, `:306-308`) | Reaches the handler once more, with `VerifiedPayment::retaken` set, where the store answers `PrefixSpend::Retaken` (the prefix released back to this payment's transaction by `PaymentStorage::release_derivation_prefix`); the handler serves a wallet answer of accepted, `isMerge: true` included. Two conditions make it so: the store answers the release and the re-take exactly (one release per prefix, one re-take per release, under concurrent calls; `MemoryPaymentStorage` does), and every gate that shares a wallet identity uses one store. A store that keeps the provided `release_derivation_prefix` releases nothing: 409 `ERR_PAYMENT_REPLAYED` before the handler. Presented a third time: 409 before the handler. Another transaction under the released prefix: 400 `ERR_INVALID_DERIVATION_PREFIX` | The released attempt served nothing, and the exact re-take is this payment's one more attempt at this gate; the reference keeps no record per prefix and cannot tell this case from a payment served before. |
| The wallet does not newly accept the payment, or its call ends in an error | The middleware calls the wallet: 409 `ERR_PAYMENT_REPLAYED` (`index.ts:306-309`), 400 `ERR_PAYMENT_FAILED` (`index.ts:348-351`) | The handler calls its wallet and answers with `VerifiedPayment::not_newly_accepted_response` (409 `ERR_PAYMENT_REPLAYED` naming `txid`, `derivationPrefix`, `derivationSuffix`, `senderIdentityKey`) or `VerifiedPayment::wallet_error_response` (400 `ERR_PAYMENT_FAILED`, this crate's fixed sentence), each with one `PaymentLogLine` for the host's log | The gate hands `VerifiedPayment` to a handler that internalizes it with the host's own wallet. |
| A price of zero | Passes with a payment record of 0 satoshis | Passes; no `VerifiedPayment` is inserted | No payment was taken. |

## Members the gate adds

- Every 503 the gate answers (`ERR_PAYMENT_UNAVAILABLE`,
  `ERR_HEADER_SERVICE_UNAVAILABLE`) carries `"retryable": true` in its body
  and `Retry-After: 5` in its headers. Each is meant to be retried with the
  same request: a challenge that could not be made or recorded, a store that
  could not spend a prefix, a header service that could not answer. The
  prefix is not spent by any of them. The reference's 503 carries neither.
- The 409 of `VerifiedPayment::not_newly_accepted_response` names the
  payment's `txid`, `derivationPrefix` and `derivationSuffix` and the
  payer's `senderIdentityKey`, what a payer or a host needs to settle that
  payment by hand. The 400 of `VerifiedPayment::wallet_error_response` says,
  on a payment's first attempt: "The payment could not be accepted. Nothing
  was served. Present this same payment once more; if it is refused, ask
  for a new challenge and pay with a new transaction. The payment already
  sent is the host's to settle or return."; on its re-take: "The payment
  could not be accepted. Nothing was served. Do not present this payment
  again: ask for a new challenge and pay with a new transaction. The payment
  already sent is the host's to settle or return." The wallet's own text is
  never in a body: it is in the response's `PaymentLogLine` alone, with the
  payment's `txid`, `derivationPrefix`, `derivationSuffix` and
  `senderIdentityKey`. Neither carries `x-bsv-payment-satoshis-paid`.
- The gate's 409 for a prefix it cannot spend (past its window, never
  recorded, or spent at a store that keeps no transaction per prefix)
  carries a `PaymentLogLine`, `payment.prefix_refused`, naming the same
  four, for the host.
- The descriptions are the gate's own words where they say more (what to
  send, what was not judged); where the reference has a sentence for the same
  answer and the gate says no more, it is the reference's. The statuses,
  codes and members are the comparison.

## What the gate never answers

A payment the client presented is never answered with a 402. A client pays
on a 402, and its wallet has sent the payment before the paid request; a
fresh challenge would ask it to pay again. The gate answers 402 only to a
request that carries no payment, as the reference does (`index.ts:442-445`).
