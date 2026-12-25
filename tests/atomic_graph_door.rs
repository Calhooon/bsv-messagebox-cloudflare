//! The atomic rule on the subject's graph (bsv-rs 0.8.1, BRC-95; the owner's
//! rulings of 2026-10-22) through the payment door: the stack's W4 rows
//! (bsv-stack-lean `corpus/beef-of-any-size/rows.json`, the words of its
//! `lean/BeefOfAnySize.lean` on the graph).
//!
//! The rows' bytes are the stack's (`corpus/beef-of-any-size/bytes/`, at
//! bsv-stack-lean `1d87346`), copied under `tests/fixtures/`:
//!
//! - `wrong_subject.bin`, 339 bytes: the subject carried and the third link
//!   outside its graph; refused `unrelatedTransaction` at 278.
//! - `unrelated.bin`, 400 bytes: a side transaction nothing in the subject's
//!   graph spends; refused `unrelatedTransaction` at 278.
//! - `example_atomic_parent.bin`, 713 bytes: the BRC-62 example behind an
//!   Atomic prefix naming the parent; the payment is outside the parent's
//!   graph, refused `unrelatedTransaction` at 521.
//! - `subject_proven_first.bin`, 331 bytes: the subject (proven, BUMP 1) the
//!   second raw transaction and its unproven ancestor the third (the TS
//!   writer's order); accepted by the rule, five elements. Through bsv-rs
//!   0.8.0 the rule was positional (the subject the last raw transaction):
//!   0.8.0's structure pass refuses these bytes `SubjectMissing` at 4.
//! - `subject_proven_first_true.bin`, 336 bytes: the row's scripted twin,
//!   every output locked by OP_TRUE; accepted by the rule (0.8.0: the same
//!   refusal).
//!
//! The rule is the door's structure pass (bsv-rs's `structure_only` reading,
//! the Lean's validity), and the two accepted rows pass it. The door judges
//! the paying output of the transaction written last, and asks that the
//! subject the Atomic prefix names be that transaction: in the two accepted
//! rows the subject is written second and an ancestor last, so the door
//! answers with its own refusal, `SubjectNotLast`, naming both transactions,
//! before any script runs. The bytes are valid by the rule; the door does
//! not say otherwise. A writer that writes the subject last (bsv-rs's
//! `Beef::to_binary_atomic`, `@bsv/sdk`'s `Beef.toBinaryAtomic`) is answered
//! by the door's other words.
//!
//! The entries are the stack's runner's (`corpus/runners/rust-message-box/`):
//! `verify_inline` on a hex carrier, `verify_at_rest` on an object read in
//! 40-byte chunks in one request, and the same with a slice of no time: the
//! first request stops after one element and the next reads the bundle whole.
//! Every entry answers the same.

use std::cell::RefCell;
use std::collections::HashMap;

use async_trait::async_trait;
use bsv_middleware_rs::{HeaderLookupError, HeaderService, PaymentVerdict};
use bsv_rs::primitives::sha256;
use bsv_rs::transaction::beef_stream::Hash32;
use bsv_rs::transaction::{Headers as Roots, Progress, StreamVerifier};
use rust_message_box::beef_door::{
    verify_at_rest, verify_inline, work_units_per_input, AtRest, BeefStore, Carrier, Chunks,
    DoorError, DoorVerdict, Named, Slice, Slices, Stamp, Terms,
};
use serde_json::json;

mod support;

/// One row: its bytes and their sha256, its chain, its payment.
struct Row {
    bytes: &'static [u8],
    sha256: &'static str,
    chain: &'static [(u32, &'static str)],
    satoshis: u64,
    script: &'static [u8],
}

const CHAIN: &[(u32, &str)] = &[(
    800_000,
    "0c1511adca15eabe28c6c6b2d0704df0500a23891071c4f658355a6e30d6aa70",
)];

const WRONG_SUBJECT: Row = Row {
    bytes: include_bytes!("fixtures/wrong_subject.bin"),
    sha256: "21daceb21815c50268ca5d6e2d519624e4644e645fd61d5f98c6e85cabf001f1",
    chain: CHAIN,
    satoshis: 1,
    script: &[],
};

const UNRELATED: Row = Row {
    bytes: include_bytes!("fixtures/unrelated.bin"),
    sha256: "67e0655ebb028993c1283fb3475bea823a5a7524f007ec8f70808612e8cbaad8",
    chain: CHAIN,
    satoshis: 1,
    script: &[],
};

/// The example's payment: 26,174 satoshis to a P2PKH script.
const P2PKH: &[u8] = &[
    0x76, 0xa9, 0x14, 0x6b, 0xfd, 0x5c, 0x7f, 0xbe, 0x21, 0x52, 0x9d, 0x45, 0x80, 0x3d, 0xbc, 0xf0,
    0xc8, 0x7d, 0xd3, 0xc7, 0x1e, 0xfb, 0xc2, 0x88, 0xac,
];

const EXAMPLE_ATOMIC_PARENT: Row = Row {
    bytes: include_bytes!("fixtures/example_atomic_parent.bin"),
    sha256: "4f231f127f854b8290bddf0a8c8df96585d89e9246d87edde004814d393d8158",
    chain: &[(
        814_435,
        "bb6f640cc4ee56bf38eb5a1969ac0c16caa2d3d202b22bf3735d10eec0ca6e00",
    )],
    satoshis: 26_174,
    script: P2PKH,
};

const SUBJECT_PROVEN_FIRST: Row = Row {
    bytes: include_bytes!("fixtures/subject_proven_first.bin"),
    sha256: "33306f928a2c84d72831e0668e5468536d921d0580ac7a0da710f9828a1e3d26",
    chain: &[
        (
            800_000,
            "0c1511adca15eabe28c6c6b2d0704df0500a23891071c4f658355a6e30d6aa70",
        ),
        (
            800_008,
            "970188a11f0f853030f9ecafcf67ce4529152fbc66b74369cb3b5f2b6e1a78b0",
        ),
    ],
    satoshis: 1,
    script: &[],
};

const SUBJECT_PROVEN_FIRST_TRUE: Row = Row {
    bytes: include_bytes!("fixtures/subject_proven_first_true.bin"),
    sha256: "e26a4d4975d4ab179d15714b3849d411b3999aa58458b8cd43d10e46e96c60d2",
    chain: &[
        (
            800_000,
            "de8e67c80efbbb46f1e67cf7189da7ebad7fc4fab9c0cf9e687c1ff7aa6935c6",
        ),
        (
            800_008,
            "ef48bebdf68fa05049ef64635d2e0a64128fb26bff0ad2b4b50ddd3be8d1a842",
        ),
    ],
    satoshis: 1,
    script: &[0x51],
};

/// Answers the row's roots at their heights; fails every other height.
struct Headers(&'static [(u32, &'static str)]);

#[async_trait]
impl HeaderService for Headers {
    async fn merkle_root_at(&self, height: u32) -> Result<String, HeaderLookupError> {
        self.0
            .iter()
            .find(|(h, _)| *h == height)
            .map(|(_, root)| root.to_string())
            .ok_or_else(|| HeaderLookupError(format!("no header at {height}")))
    }
}

struct Bytes {
    data: Vec<u8>,
    at: usize,
}

#[async_trait(?Send)]
impl Chunks for Bytes {
    async fn next(&mut self) -> Result<Option<Vec<u8>>, String> {
        if self.at >= self.data.len() {
            return Ok(None);
        }
        let end = (self.at + 40).min(self.data.len());
        let chunk = self.data[self.at..end].to_vec();
        self.at = end;
        Ok(Some(chunk))
    }
}

struct Store {
    object: Vec<u8>,
    state: RefCell<HashMap<String, Vec<u8>>>,
}

const KEY: &str = "02aa/atomic.beef";

#[async_trait(?Send)]
impl BeefStore for Store {
    async fn stamp(&self, key: &str) -> Result<Option<Stamp>, String> {
        Ok((key == KEY).then(|| Stamp {
            size: self.object.len() as u64,
            etag: "atomic".to_string(),
        }))
    }
    async fn open(&self, _key: &str, from: u64, _stamp: &Stamp) -> Result<Box<dyn Chunks>, String> {
        Ok(Box::new(Bytes {
            data: self.object[from as usize..].to_vec(),
            at: 0,
        }))
    }
    async fn load(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
        Ok(self.state.borrow().get(key).cloned())
    }
    async fn save(&self, key: &str, state: Vec<u8>) -> Result<(), String> {
        self.state.borrow_mut().insert(key.to_string(), state);
        Ok(())
    }
    async fn clear(&self, key: &str) -> Result<(), String> {
        self.state.borrow_mut().remove(key);
        Ok(())
    }
}

fn block_on<T>(run: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(run)
}

fn terms(row: &Row) -> Terms<'static> {
    Terms {
        output_index: 0,
        expected_script: row.script,
        required_satoshis: row.satoshis,
    }
}

fn inline(row: &Row) -> Result<DoorVerdict, DoorError> {
    let hexed = hex::encode(row.bytes);
    block_on(verify_inline(
        &Carrier::Hex(&hexed),
        &terms(row),
        Some(&Headers(row.chain)),
    ))
}

/// The object through the door, request after request; the answer and the
/// requests it took. The door's state is gone once it has answered.
fn at_rest(row: &Row, millis: u64) -> (Result<DoorVerdict, DoorError>, u64) {
    let store = Store {
        object: row.bytes.to_vec(),
        state: RefCell::new(HashMap::new()),
    };
    let answer = at_rest_in(&store, row, millis);
    assert!(store.state.borrow().is_empty(), "no state is left behind");
    answer
}

fn at_rest_in(store: &Store, row: &Row, millis: u64) -> (Result<DoorVerdict, DoorError>, u64) {
    let clock = || 0u64;
    let slices = Slices {
        time: Slice {
            clock: &clock,
            millis,
        },
        lookups: usize::MAX,
        inputs: u64::MAX,
        weight: u64::MAX,
        work_units: work_units_per_input(),
    };
    for requests in 1.. {
        match block_on(verify_at_rest(
            store,
            KEY,
            &terms(row),
            Some(&Headers(row.chain)),
            &slices,
        )) {
            Ok(AtRest::Done(verdict)) => return (Ok(verdict), requests),
            Ok(AtRest::Pending(_)) => continue,
            Ok(AtRest::NotFound) => panic!("the object is there"),
            Err(asked) => return (Err(asked), requests),
        }
    }
    unreachable!()
}

/// The answer of every entry, each the same; the requests the entry whose
/// first reading stops took.
fn door_answer(row: &Row) -> (Result<DoorVerdict, DoorError>, u64) {
    if !row.sha256.is_empty() {
        assert_eq!(
            hex::encode(sha256(row.bytes)),
            row.sha256,
            "the row's bytes"
        );
    }
    let answer = inline(row);
    let (one, requests) = at_rest(row, u64::MAX);
    assert_eq!(requests, 1);
    assert_eq!(one, answer, "at rest, one request");
    let (again, requests) = at_rest(row, 0);
    assert_eq!(requests, 2, "a reading that stops, then a whole one");
    assert_eq!(again, answer, "at rest, read again");
    (answer, requests)
}

/// The verdict of every entry, each the same.
fn door(row: &Row) -> (DoorVerdict, u64) {
    let (answer, requests) = door_answer(row);
    (answer.expect("a verdict"), requests)
}

/// Refused `unrelatedTransaction` at `offset`: the bytes are why.
fn unrelated_at(verdict: &DoorVerdict, offset: u64) {
    assert!(
        matches!(verdict.word, PaymentVerdict::Unverifiable(_)),
        "{verdict:?}"
    );
    assert_eq!(
        verdict.named,
        Some(Named {
            offset,
            kind: "UnrelatedTransaction".to_string(),
        }),
        "{verdict:?}"
    );
    assert_eq!(verdict.subject, None);
}

#[test]
fn wrong_subject_is_unrelated_at_278() {
    let (verdict, _) = door(&WRONG_SUBJECT);
    unrelated_at(&verdict, 278);
}

#[test]
fn unrelated_is_unrelated_at_278() {
    let (verdict, _) = door(&UNRELATED);
    unrelated_at(&verdict, 278);
}

#[test]
fn example_atomic_parent_is_unrelated_at_521() {
    let (verdict, _) = door(&EXAMPLE_ATOMIC_PARENT);
    unrelated_at(&verdict, 521);
}

/// Every root carried: the door's structure pass asks the roots after it.
struct AnyRoot;

impl Roots for AnyRoot {
    fn carries(&self, _height: u64, _root: &Hash32) -> bool {
        true
    }
}

/// The rule alone: the structure pass's verdict is valid, after `elements`.
fn the_rule_accepts(row: &Row, elements: u64) {
    let mut reader = StreamVerifier::structure_only(row.bytes, AnyRoot, None);
    let mut read = 0;
    loop {
        if let Progress::Verdict(verdict) = reader.step().unwrap() {
            assert!(verdict.is_valid(), "{verdict:?}");
            break;
        }
        read += 1;
    }
    assert_eq!(read, elements);
}

/// The door's own refusal: the Atomic prefix names `subject`, and the
/// transaction written last, whose output the door judges, is `last`. It says
/// what to do, and never that the bytes are wrong.
fn subject_not_last(answer: &Result<DoorVerdict, DoorError>, subject: &str, last: &str) {
    let said = format!("{answer:?}");
    assert!(said.contains("SubjectNotLast"), "{said}");
    assert!(said.contains(subject), "names the prefix's subject: {said}");
    assert!(
        said.contains(last),
        "names the transaction written last: {said}"
    );
    let lower = said.to_lowercase();
    assert!(!lower.contains("invalid"), "{said}");
    assert!(!lower.contains("malformed"), "{said}");
}

/// A transaction's id as it is displayed.
fn display(raw: &[u8]) -> String {
    hex::encode(
        support::hash(raw)
            .iter()
            .rev()
            .copied()
            .collect::<Vec<u8>>(),
    )
}

/// The two accepted rows' prefix subject (written second) and the ancestor
/// written last, as the library reads the row's bytes.
fn subject_and_last(row: &Row) -> (String, String) {
    let beef = bsv_rs::transaction::Beef::from_binary(row.bytes).expect("the row parses");
    let subject = beef.atomic_txid.clone().expect("an Atomic prefix");
    let last = beef.txs.last().expect("a transaction").txid();
    assert_ne!(subject, last, "the subject is not written last");
    (subject, last)
}

#[test]
fn subject_proven_first_is_accepted_by_the_rule_and_the_door_asks_for_it_last() {
    the_rule_accepts(&SUBJECT_PROVEN_FIRST, 5);
    let (answer, _) = door_answer(&SUBJECT_PROVEN_FIRST);
    let (subject, last) = subject_and_last(&SUBJECT_PROVEN_FIRST);
    subject_not_last(&answer, &subject, &last);
}

#[test]
fn subject_proven_first_true_is_accepted_by_the_rule_and_the_door_asks_for_it_last() {
    the_rule_accepts(&SUBJECT_PROVEN_FIRST_TRUE, 5);
    let (answer, _) = door_answer(&SUBJECT_PROVEN_FIRST_TRUE);
    let (subject, last) = subject_and_last(&SUBJECT_PROVEN_FIRST_TRUE);
    subject_not_last(&answer, &subject, &last);
}

// ---- a subject the prefix names, written before the transaction it spends ----

/// One BUMP (BRC-74) of one leaf at `height`: a block of one transaction,
/// whose root is that txid.
fn one_leaf_bump(height: u32, txid: &[u8; 32], out: &mut Vec<u8>) {
    out.push(0xfe);
    out.extend_from_slice(&height.to_le_bytes());
    out.push(1); // tree height
    out.push(1); // one leaf at level 0
    out.push(0); // offset 0
    out.push(2); // the leaf is a txid
    out.extend_from_slice(txid);
}

/// An Atomic BEEF (BRC-95 over BEEF V2) of two proven transactions: `paid`,
/// which pays the server the fee at output 0, and the prefix's subject, which
/// spends it and pays nothing the door asks for; the subject written FIRST
/// and `paid` LAST. The rule holds it valid (the subject's graph reaches
/// `paid`; position is not judged). Its roots, display hex, by height.
fn subject_first_paid_last() -> (Vec<u8>, String, String, Vec<(u32, String)>) {
    let paid = support::raw_tx(&[0x11; 32], support::FEE, &support::server_script(), 0);
    let subject = support::raw_tx(&support::hash(&paid), 1, support::SPENT, 0);
    let mut beef = Vec::new();
    beef.extend_from_slice(&0x0101_0101u32.to_le_bytes());
    beef.extend_from_slice(&support::hash(&subject));
    beef.extend_from_slice(&0xEFBE_0002u32.to_le_bytes());
    beef.push(2); // two BUMPs
    one_leaf_bump(support::HEIGHT, &support::hash(&paid), &mut beef);
    one_leaf_bump(support::HEIGHT + 1, &support::hash(&subject), &mut beef);
    beef.push(2); // two transactions
    beef.extend_from_slice(&[1, 1]); // the subject, proven by BUMP 1
    beef.extend_from_slice(&subject);
    beef.extend_from_slice(&[1, 0]); // the paid transaction, proven by BUMP 0
    beef.extend_from_slice(&paid);
    let roots = vec![
        (support::HEIGHT, display(&paid)),
        (support::HEIGHT + 1, display(&subject)),
    ];
    (beef, display(&subject), display(&paid), roots)
}

/// A row of these bytes, terms the paid transaction meets and the subject
/// does not.
fn subject_first_row() -> (Row, String, String) {
    let (beef, subject, last, roots) = subject_first_paid_last();
    let chain: Vec<(u32, &'static str)> = roots
        .into_iter()
        .map(|(h, r)| (h, &*Box::leak(r.into_boxed_str())))
        .collect();
    let row = Row {
        bytes: Box::leak(beef.into_boxed_slice()),
        sha256: "",
        chain: Box::leak(chain.into_boxed_slice()),
        satoshis: support::FEE,
        script: Box::leak(support::server_script().into_boxed_slice()),
    };
    (row, subject, last)
}

#[test]
fn a_subject_written_before_the_transaction_it_spends_is_asked_for_last() {
    let (row, subject, last) = subject_first_row();
    // The stack holds the bytes valid, and its verdict names the subject.
    let mut reader = StreamVerifier::structure_only(row.bytes, AnyRoot, None);
    let verdict = loop {
        if let Progress::Verdict(verdict) = reader.step().unwrap() {
            break verdict;
        }
    };
    assert!(verdict.is_valid(), "{verdict:?}");
    assert!(
        format!("{verdict:?}").contains(&format!("{:?}", &row.bytes[4..36])),
        "the library's verdict names the prefix's subject: {verdict:?}"
    );
    // The door judges the transaction written last, so it asks for the
    // subject there: inline, at rest in one request, and read again.
    let (answer, _) = door_answer(&row);
    subject_not_last(&answer, &subject, &last);
}

#[test]
fn the_route_answers_the_doors_own_refusal_by_its_code_and_says_what_to_do() {
    let (beef, subject, last, roots) = subject_first_paid_last();
    let chain: &'static [(u32, &'static str)] = Box::leak(
        roots
            .into_iter()
            .map(|(h, r)| (h, &*Box::leak(r.into_boxed_str())))
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    );
    let sender = support::wallet(support::SENDER_KEY).identity_key().to_hex();
    let server_output = json!({
        "outputIndex": 0,
        "protocol": "wallet payment",
        "paymentRemittance": {
            "derivationPrefix": support::PREFIX,
            "derivationSuffix": support::SUFFIX,
            "senderIdentityKey": sender
        }
    });
    let judged = block_on(rust_message_box::payments::judge_delivery_output(
        &json!(hex::encode(&beef)),
        &server_output,
        support::FEE,
        &sender,
        &support::wallet(support::SERVER_KEY),
        Some(&Headers(chain)),
    ));
    let (body, status) = match judged {
        Err(refused) => refused,
        Ok(judged) => panic!("served on the transaction written last: {}", judged.txid),
    };
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["code"], "ERR_SUBJECT_NOT_LAST", "{body}");
    let description = body["description"].as_str().unwrap_or_default();
    assert!(
        description
            .contains("This door judges the transaction written last: write the subject last."),
        "{description}"
    );
    assert!(
        description.contains(&subject) && description.contains(&last),
        "{description}"
    );
    let lower = body.to_string().to_lowercase();
    assert!(
        !lower.contains("invalid") && !lower.contains("malformed"),
        "{body}"
    );
}

#[test]
fn a_subject_written_last_is_judged_as_before() {
    let chain = support::chain_atomic_beef(3, 0);
    let root: &'static str = Box::leak(chain.root.clone().into_boxed_str());
    let row = Row {
        bytes: Box::leak(chain.beef.clone().into_boxed_slice()),
        sha256: "",
        chain: Box::leak(vec![(support::HEIGHT, root)].into_boxed_slice()),
        satoshis: support::FEE,
        script: Box::leak(support::server_script().into_boxed_slice()),
    };
    let (verdict, _) = door(&row);
    assert_eq!(
        verdict.word,
        PaymentVerdict::Verified {
            satoshis: support::FEE
        }
    );
    assert_eq!(
        verdict.subject.map(|s| s.to_vec()),
        Some(row.bytes[4..36].to_vec()),
        "the subject is the prefix's"
    );
}
