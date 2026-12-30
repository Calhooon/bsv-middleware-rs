//! `bsv-middleware-core`'s payment kit through the gate: a request through a
//! router with the gate in front, in both transports, the prefix one the gate
//! issued. The kit fixes the script a payment pays, which no issued prefix
//! derives, so the gate here is told that script ([`PaymentGate::expected`]);
//! every other step is the gate's own.

use super::*;
use crate::{ChainParams, ChainTip, HeaderLookupError};
use axum::routing::post;
use axum::Router;
use bsv_middleware_core::conformance::payment::{
    self, Case, Class, Spend, Tx, EVERY_FORM_SEED, MTP,
};
use bsv_middleware_core::node_word;
use bsv_middleware_core::{
    PaymentVerdict as Word, ReaderRefusal as Typed, TipAnswer, UnverifiableReason as Why,
};
use bsv_rs::primitives::PrivateKey;
use bsv_rs::script::NotJudgedCause;
use bsv_rs::transaction::beef_stream::{MiningCheck, SpendRefusal};
use bsv_rs::transaction::{Reason, Refusal};
use tower::ServiceExt;

use crate::payment_core::from_core;

/// A case's header source as this crate's trait.
struct CaseHeaders(Case);

#[async_trait]
impl HeaderService for CaseHeaders {
    async fn merkle_root_at(&self, height: u32) -> Result<String, HeaderLookupError> {
        self.0
            .roots
            .iter()
            .find(|(h, _)| *h == height)
            .map(|(_, root)| root.clone())
            .ok_or_else(|| HeaderLookupError(format!("no header at {height}")))
    }
    async fn mining_tip(&self) -> Result<Option<ChainTip>, HeaderLookupError> {
        Ok(self.0.tip.map(|height| ChainTip::new(height, MTP)))
    }
    fn chain_params(&self) -> ChainParams {
        self.0.chain.clone()
    }
}

/// The payment `case` through the gate, in the header or in the body: the
/// status, the body, and the transaction the handler received.
async fn present(case: &Case, in_body: bool) -> (StatusCode, Value, Option<VerifiedPayment>) {
    let wallet = ProtoWallet::new(Some(PrivateKey::from_hex(payment::SERVER_KEY).unwrap()));
    let prefix = create_derivation_prefix(&wallet).unwrap();
    let mut gate = PaymentGate::new(
        wallet,
        case.price,
        Some(Arc::new(CaseHeaders(case.clone()))),
    );
    gate.expected = Some(hex::decode(&case.expected_script).unwrap());
    gate.prefixes
        .store_derivation_prefix(&prefix, 60)
        .await
        .unwrap();
    let received = Arc::new(Mutex::new(None));
    let handler = received.clone();
    let app = Router::new()
        .route(
            "/paid",
            post(move |payment: VerifiedPayment| async move {
                *handler.lock().unwrap() = Some(payment);
            }),
        )
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(gate),
            require_payment,
        ));
    let mut header = json!({ "derivationPrefix": prefix, "derivationSuffix": "c3VmZml4" });
    let body = if in_body {
        Body::from(case.bytes.clone())
    } else {
        header["transaction"] = STANDARD.encode(&case.bytes).into();
        Body::empty()
    };
    let mut request = Request::post("/paid")
        .header(payment_headers::PAYMENT, header.to_string())
        .body(body)
        .unwrap();
    request
        .extensions_mut()
        .insert(AuthContext::authenticated(payment::sender()));
    let response = app.oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let received = received.lock().unwrap().take();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        received,
    )
}

/// The gate's answer as the kit reads one: the status, the code, the node's
/// code and cause in `data`; where one status and code answer several
/// refusals of the payment, the description's first words.
fn class_of(status: StatusCode, body: &Value, received: Option<&VerifiedPayment>) -> Class {
    let word = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let description = word(&body["description"]);
    match (status.as_u16(), body["code"].as_str().unwrap_or_default()) {
        (200, _) => Class::Taken {
            txid: received.expect("the handler ran").txid(),
        },
        (422, "ERR_PAYMENT_NOT_JUDGED") => Class::NotJudged {
            cause: word(&body["cause"]),
        },
        (503, "ERR_HEADER_SERVICE_UNAVAILABLE") => Class::HeaderLookupFailed,
        (400, "ERR_INVALID_PAYMENT") => {
            if !body["data"].is_null() {
                Class::Refused {
                    code: word(&body["data"]["code"]),
                }
            } else if description.starts_with("merkle root") {
                Class::RootMismatch
            } else if description == NOT_ATOMIC {
                Class::Other("NotAtomic".into())
            } else if description.starts_with("payment cannot be verified: BEEF is invalid") {
                Class::Other("InvalidBeef".into())
            } else {
                Class::Other(description)
            }
        }
        (status, code) => Class::Other(format!("{status} {code}")),
    }
}

/// A case through the gate in both transports, which answer alike.
async fn through_the_gate(case: Case) -> Class {
    let (status, body, received) = present(&case, false).await;
    let in_header = class_of(status, &body, received.as_ref());
    let (status, body, received) = present(&case, true).await;
    let in_body = class_of(status, &body, received.as_ref());
    assert_eq!(in_header, in_body, "{}", case.name);
    in_body
}

/// One stack of a script may hold 32,000,000 bytes at this crate's doors, the
/// core's default being 1,000,000; the kit holds a door to that default in
/// one case, whose script stores 2^20 bytes in the era its coin's proof
/// gives. Here it runs, and the payment is taken: exactly that case is off.
/// Past 32,000,000 the answer is the kit's
/// (`past_this_crates_memory_budget`).
const UNDER_THIS_CRATES_BUDGET: &str =
    "the same payment, its root carried: its era's memory budget";

/// The kit's payment whose coin runs past a memory budget in its proof's era,
/// past this crate's: 25 doublings, 2^25 bytes.
fn past_this_crates_memory_budget() -> Case {
    let mut lock = vec![0x51, 0x8d];
    for _ in 0..25 {
        lock.extend_from_slice(&[0x76, 0x7e]);
    }
    lock.extend_from_slice(&[0x75, 0x51]);
    payment::build(&[Tx::proven(950_000)], 0, &Spend::plain(&lock))
        .case("past 32,000,000 bytes a stack", Some(960_000))
}

#[tokio::test]
async fn the_payment_kit_through_the_gate() {
    let report = payment::run(through_the_gate).await;
    println!(
        "the gate: {} cases, {} off\n{}",
        report.outcomes.len(),
        report.wrong().len(),
        report.table()
    );
    let off = report.wrong();
    assert_eq!(off.len(), 1, "{off:?}");
    assert_eq!(off[0].name, UNDER_THIS_CRATES_BUDGET);
    assert!(matches!(off[0].got, Class::Taken { .. }), "{off:?}");
}

#[tokio::test]
async fn past_this_crates_memory_budget_a_payment_is_not_judged() {
    assert_eq!(
        through_the_gate(past_this_crates_memory_budget()).await,
        Class::NotJudged {
            cause: node_word::MEMORY_BUDGET.into()
        }
    );
}

#[tokio::test]
async fn the_property_over_every_form_through_the_gate() {
    let count = std::env::var("EVERY_FORM_COUNT")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(4_000);
    let report = payment::every_form(count, EVERY_FORM_SEED, through_the_gate).await;
    println!("{count} forms: {:?}", report.classes);
    for d in report.differ.iter().take(10) {
        println!(
            "form {} (tip {:?}): {}; door {}; library {}; {}",
            d.n, d.tip, d.why, d.door, d.library, d.bytes
        );
    }
    assert!(
        report.differ.is_empty(),
        "{} of {count} forms differ",
        report.differ.len()
    );
}

/// Both transports hand the payment on as the payer sent it: a bundle that
/// writes the payment twice is judged, and received, byte for byte.
#[tokio::test]
async fn the_handler_receives_the_bytes_the_payer_sent() {
    let built = payment::build(&[Tx::proven(900_000)], 0, &Spend::plain(&[0x51]));
    let mut case = built.case("the payment written twice", Some(960_000));
    // The prefix (36), the version word (4), one BUMP of one leaf: its count
    // (1), height (5), levels, leaves, offset and flag (4) and txid (32); then
    // the count of the transactions.
    let count = 36 + 4 + 1 + 5 + 4 + 32;
    assert_eq!(case.bytes[count], 2);
    case.bytes[count] = 3;
    case.bytes.push(0);
    case.bytes.extend_from_slice(&built.subject);
    for in_body in [false, true] {
        let (status, body, received) = present(&case, in_body).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(received.unwrap().transaction, case.bytes);
    }
}

/// Every answer of the core's check at this crate's doors: the variant, and
/// through the gate the status, the code and the node's code.
#[tokio::test]
async fn every_answer_of_the_core_has_one_answer_here() {
    let txid = || "11".repeat(32);
    let wire = [0x11; 32];
    let (offset, input) = (7u64, Some(0u32));
    // A resource limit is bsv-rs's to make: the core's own answer to a
    // payment past its default budget carries one.
    let past = payment::past_the_budget_in_its_proofs_era().case("past", Some(960_000));
    let memory = bsv_middleware_core::verify_brc29_script_payment_stream_with_limits(
        &past.expected_script,
        &mut SliceSource::new(&past.bytes),
        past.output_index,
        past.price,
        Some(&past.headers()),
        None,
        None,
        None,
    )
    .await
    .unwrap()
    .unwrap_err();
    assert!(matches!(memory.typed, Some(Typed::Memory { .. })));

    let why = |reason| Word::Unverifiable { reason };
    let spend = |why| Typed::Spend {
        offset,
        txid: wire,
        input,
        why,
    };
    let spend_refused = |text: &str| {
        why(Why::SpendRefused {
            offset,
            txid: txid(),
            input,
            why: text.into(),
        })
    };
    let tip = |tip| {
        (
            why(Why::MiningContextUnavailable {
                offset,
                txid: txid(),
                input,
                check: "Finality".into(),
            }),
            Some(Typed::Context {
                offset,
                txid: wire,
                input,
                check: MiningCheck::Finality,
                tip,
            }),
        )
    };
    let not_judged = |cause| {
        why(Why::NotJudged {
            offset,
            txid: txid(),
            input,
            cause,
            detail: "in words".into(),
        })
    };
    let work = || {
        why(Why::WorkNotJudged {
            offset,
            txid: txid(),
            input,
            cause: "work".into(),
        })
    };
    let genesis = NotJudgedCause::PreGenesisCoin {
        height: 1,
        genesis_height: 2,
    };
    // The core's answer; the variant here; the status, the code, `data.code`.
    type Row = (
        (Word, Option<Typed>),
        &'static str,
        (u16, &'static str, &'static str),
    );
    const INVALID: (u16, &str, &str) = (400, "ERR_INVALID_PAYMENT", "");
    const NOT_JUDGED: (u16, &str, &str) = (422, "ERR_PAYMENT_NOT_JUDGED", "ERR_NOT_JUDGED");
    let rows: Vec<Row> = vec![
        (
            (
                Word::Underpaid {
                    paid: 1,
                    required: 2,
                },
                None,
            ),
            "Underpaid",
            INVALID,
        ),
        (
            (
                Word::WrongScript {
                    expected: "51".into(),
                    actual: "52".into(),
                },
                None,
            ),
            "WrongScript",
            INVALID,
        ),
        (
            (Word::NoHeaderService, None),
            "NoHeaderService",
            (500, "ERR_PAYMENT_INTERNAL", ""),
        ),
        (
            (
                Word::RootMismatch {
                    height: 9,
                    root: txid(),
                },
                None,
            ),
            "RootMismatch",
            INVALID,
        ),
        (
            (
                why(Why::InvalidBeef {
                    offset,
                    kind: "NoInputs".into(),
                    reason: "NoInputs".into(),
                }),
                Some(Typed::Invalid(Refusal::new(offset, Reason::NoInputs))),
            ),
            "InvalidBeef",
            INVALID,
        ),
        (
            (
                spend_refused("Script"),
                Some(spend(SpendRefusal::Script("no".into()))),
            ),
            "SpendRefused",
            (400, "ERR_INVALID_PAYMENT", "ERR_SPEND_REFUSED"),
        ),
        (
            (
                spend_refused("NonFinal { lock_time: 5 }"),
                Some(spend(SpendRefusal::NonFinal { lock_time: 5 })),
            ),
            "SpendRefused",
            (400, "ERR_INVALID_PAYMENT", "ERR_NOT_FINAL"),
        ),
        (
            (
                spend_refused("PrematureCoinbase { height: 5 }"),
                Some(spend(SpendRefusal::PrematureCoinbase { height: 5 })),
            ),
            "SpendRefused",
            (400, "ERR_INVALID_PAYMENT", "ERR_IMMATURE_COINBASE"),
        ),
        (
            (
                why(Why::SizeNotJudged {
                    size: Some(3),
                    budget: 2,
                }),
                None,
            ),
            "SizeNotJudged",
            (413, "ERR_PAYMENT_SIZE", ""),
        ),
        ((why(Why::NotAtomic), None), "NotAtomic", INVALID),
        ((why(Why::NoTransaction), None), "NoTransaction", INVALID),
        (
            (
                why(Why::OutputMissing {
                    output_index: 1,
                    output_count: 1,
                }),
                None,
            ),
            "OutputMissing",
            INVALID,
        ),
        (
            (why(Why::NoProof { txid: txid() }), None),
            "NoProof",
            INVALID,
        ),
        (
            (why(Why::KeyDerivation("no key".into())), None),
            "KeyDerivation",
            INVALID,
        ),
        (
            (
                why(Why::HeaderLookupFailed {
                    height: 9,
                    reason: "down".into(),
                }),
                None,
            ),
            "HeaderLookupFailed",
            (503, "ERR_HEADER_SERVICE_UNAVAILABLE", ""),
        ),
        (
            (
                why(Why::SubjectNotLast {
                    last: txid(),
                    spent_by: txid(),
                }),
                None,
            ),
            "SubjectNotLast",
            (400, "ERR_SUBJECT_NOT_LAST", ""),
        ),
        (
            (
                why(Why::SubjectNotDetermined {
                    last: txid(),
                    reason: "RepeatedLastEntry".into(),
                }),
                None,
            ),
            "SubjectNotDetermined",
            (400, "ERR_SUBJECT_NOT_DETERMINED", ""),
        ),
        // The host names no tip; the host's tip could not be had.
        (tip(TipAnswer::NotNamed), "MiningTipNotNamed", NOT_JUDGED),
        (
            tip(TipAnswer::Unanswered),
            "MiningContextUnavailable",
            (503, "ERR_HEADER_SERVICE_UNAVAILABLE", ""),
        ),
        ((memory.verdict, memory.typed), "SpendRefused", NOT_JUDGED),
        // This crate names no work bound; the answer, were one given.
        (
            (
                work(),
                Some(Typed::NotJudged {
                    offset,
                    txid: wire,
                    input: 0,
                    cause: genesis,
                }),
            ),
            "SpendRefused",
            NOT_JUDGED,
        ),
        (
            (
                work(),
                Some(Typed::Declined {
                    offset,
                    txid: wire,
                    input,
                    why: SpendRefusal::NotJudged {
                        input: 0,
                        cause: genesis,
                    },
                }),
            ),
            "SpendRefused",
            NOT_JUDGED,
        ),
        // The node's word of the spend's era, by its cause.
        (
            (not_judged("coinEraUnsettled"), None),
            "NotJudged",
            NOT_JUDGED,
        ),
        ((not_judged("beforeGenesis"), None), "NotJudged", NOT_JUDGED),
        ((not_judged("memoryBudget"), None), "NotJudged", NOT_JUDGED),
        ((not_judged("needsTip"), None), "NotJudged", NOT_JUDGED),
        ((not_judged("other"), None), "NotJudged", NOT_JUDGED),
    ];
    println!("| variant | status | code | data.code | cause |");
    for ((word, typed), variant, (status, code, node_code)) in rows {
        let asked = format!("{word:?}");
        let Ok(Judged::Refused { verdict, node }) = from_core(word, typed) else {
            panic!("{asked}: no refusal");
        };
        let name = match &verdict {
            PaymentVerdict::Unverifiable(reason) => format!("{reason:?}"),
            word => format!("{word:?}"),
        };
        let name = name.split(|c: char| !c.is_alphanumeric()).next().unwrap();
        assert_eq!(name, variant, "{asked}");
        let response = refusal(&verdict, node);
        assert_eq!(response.status().as_u16(), status, "{asked}");
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["code"], code, "{asked}: {body}");
        assert_eq!(
            body["data"]["code"].as_str().unwrap_or_default(),
            node_code,
            "{asked}: {body}"
        );
        // A payment not judged names its cause beside the code; no other
        // answer does.
        assert_eq!(body["cause"], body["data"]["cause"], "{asked}: {body}");
        assert_eq!(!body["cause"].is_null(), status == 422, "{asked}: {body}");
        println!(
            "| {variant} | {status} | {code} | {node_code} | {} |",
            body["cause"].as_str().unwrap_or_default()
        );
    }
    // No refusal and no acceptance: an answer this crate does not read is an
    // error, which the gate answers as a payment it could not read.
    for word in [
        Word::Verified { satoshis: 1 },
        why(Why::MalformedTransaction("not one this reads".into())),
        why(Why::RootsUnchecked {
            satoshis: 1,
            roots: 1,
        }),
    ] {
        assert!(from_core(word, None).is_err());
    }
    let unread = unreadable_body();
    assert_eq!(unread.status(), StatusCode::BAD_REQUEST);
}

/// The 422 body, whole.
#[tokio::test]
async fn a_payment_not_judged_names_its_cause_in_the_body() {
    let (status, body, _) = present(&past_this_crates_memory_budget(), true).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    println!("{}", serde_json::to_string_pretty(&body).unwrap());
    assert_eq!(body["status"], "error");
    assert_eq!(body["code"], "ERR_PAYMENT_NOT_JUDGED");
    assert_eq!(body["cause"], "memoryBudget");
    assert_eq!(body["data"]["code"], "ERR_NOT_JUDGED");
    assert_eq!(body["data"]["cause"], "memoryBudget");
    assert_eq!(body["data"]["input"], 0);
    assert_eq!(body["data"]["txid"].as_str().unwrap().len(), 64);
}
