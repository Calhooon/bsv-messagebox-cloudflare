//! The payment door's reader (0.4.0, the no-limits program): a payment's BEEF
//! read as a stream, one element in hand, never refused for its counts. The
//! route holds a payment's bytes to `payments::payment_budget_bytes()` before
//! the reader is reached (`payments::check_payment_size` inline,
//! `verify_at_rest_within` at rest); the reader itself names no size.
//!
//! The reader is bsv-rs 0.4.5's `StreamVerifier`
//! (`src/transaction/beef_stream.rs:2770-2950`): one step per element, a
//! `Cursor` between any two, and under a budget a pause between two inputs
//! of a transaction (`step_until`, `Timed::Paused`), the cursor then naming
//! the input reached (`Cursor::input_reached`). What it holds is the element in hand and its
//! index (one entry per element); what it refuses is invalid bytes, at an
//! offset, by one of twenty kinds, none of which is a size or a count. The
//! nineteenth is 0.4.1's: a transaction with no input is no transaction
//! (`Kind::NoInputs`, at its leading byte), with or without a BUMP. The
//! twentieth is 0.4.3's (#59): a transaction with an input and no output is
//! no transaction either (`Kind::NoOutputs`, at its leading byte); one with
//! neither is `NoInputs`, the node's order.
//!
//! The reading runs the scripts (NL-4c): every input of an unproven
//! transaction is executed against the parent output the index kept, and an
//! unproven transaction may not pay out more than it spends
//! (`StreamVerifier::new`, `BeefIndex::check_spends_of`, `:2063-2167`). A
//! spend the interpreter refuses is refused here, at the input's offset
//! (`SpendRefused`): a payment whose ancestry nobody signed is no payment.
//! A LOCAL Work decline instead leaves validity undetermined and names the
//! per-input budget and the work spent. The budget is reapplied after resume.
//! What that costs is said plainly: beside the index the reader keeps each
//! transaction's outputs until an input of the BEEF spends them, so an
//! output nothing in the BEEF spends is held to the end of the reading.
//!
//! The six words are bsv-middleware-rs 0.4.1's. Its `verify_payment` reads
//! the whole payment in one pass (`verify_stream` behind a tee,
//! `src/payment_core.rs:350-364`) and keeps no cursor, so a payment at rest
//! could not be read across requests through it. The door reads the structure
//! and the scripts itself and hands the middleware the one thing its words
//! are about: the subject transaction, for the output check
//! (`verify_payment_output_only`). The order (0.4.4, bsv-low #591 H1): no
//! header service; then the structure, read with no script run
//! (`InvalidBeef`); then the output (script, then amount), so a body that
//! pays nothing is refused before it costs a script; then the scripts, a
//! second reading of a payment that pays (`SpendRefused`); then a proof; then
//! a height no header can carry; then the roots, lowest height first, a root
//! the header does not carry before a lookup that could not answer. Through
//! 0.4.3 the scripts ran before the output was read, the middleware's own
//! order (`src/payment_core.rs:578-652`): a wide body carrying no satoshis
//! cost the whole walk. No root is asked before the output is judged and the
//! scripts allow every spend, so a payment that does not pay costs the
//! header service nothing; no payment is accepted with a root unasked.
//!
//! Two sources: the inline `payment.tx` (`Carrier`, decoded a chunk at a time
//! from the JSON value the request carried; the BRC-31 layer, bsv-middleware-
//! cloudflare 0.5.0, has read that body whole before the route runs, as it
//! signs over it: `src/transport/cloudflare.rs:168-178`) and an object at rest
//! (`BeefStore`, the R2 bucket in the Worker). Only bytes at rest can be
//! resumed: `verify_at_rest` reads for one slice (of time, and of inputs
//! run), saves the cursor beside the object and answers `Pending`; the next
//! request continues from the cursor's offset. Since 0.4.4 the slice is asked
//! between two inputs as well as between two elements, so a wide transaction
//! pauses inside itself and the next request runs its scripts from the input
//! reached, never from its first (bsv-rs 0.4.4, bsv-low #591 H1).

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read};
use std::rc::Rc;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use bsv_middleware_rs::{
    verify_payment_output_only, HeaderLookupError, HeaderService, PaymentToVerify, PaymentVerdict,
    UnverifiableReason,
};
// `inline_spool_key` hashes the decoded inline payment a chunk at a time with
// bsv-rs 0.6.1's incremental `Sha256`; collecting the chunks would hold the
// whole payment the door never holds (bsv-low #591 H1).
use bsv_rs::primitives::hash::Sha256;
use bsv_rs::primitives::sha256d;
use bsv_rs::transaction::beef_stream::{display_hex, Hash32, SpendRefusal, Step};
use bsv_rs::transaction::{
    BeefDecoder, Cursor, Element, Headers, Progress, StreamVerifier, Timed, Verdict,
};
use serde_json::Value;

/// The bytes the door decodes from an inline payment at a time.
const CHUNK: usize = 64 * 1024;

/// The time one request reads an object at rest before it saves its cursor:
/// a slice of the work, not a bound on it. A Worker's request has 30 s of CPU
/// by default; the clock here is wall time read at each chunk of the object
/// (it only moves at I/O), which is never less than the CPU spent.
pub const VERIFY_SLICE_MILLIS: u64 = 15_000;

/// The header lookups one request makes for an object at rest before it saves
/// its place: each is a subrequest, and a request has a bounded number of
/// those. A slice, not a bound.
pub const ROOT_LOOKUPS_PER_PASS: usize = 500;

/// The inputs whose scripts one request runs for an object at rest before it
/// saves its place (0.4.4, bsv-rs 0.4.4's clock between inputs): the slice
/// counted in work, beside the slice in time. A Worker's clock moves only at
/// I/O, and between two inputs of a transaction in hand there is none, so the
/// time slice alone never pauses inside a transaction there; this does. A
/// slice, not a bound. At 0.4.4 a P2PKH input under a FORKID digest costs
/// about 51 us native release (`tests/hostile_wide_door.rs`,
/// `the_widest_element_at_0_4_4`), so 20,000 of them about 1.1 s.
pub const SCRIPT_INPUTS_PER_PASS: u64 = 20_000;

/// The weight one request's inputs may carry before it saves its place: each
/// input weighs the bytes of the transaction it is in (about: the bytes the
/// reading fetched since the element before it). A signature over the
/// original digest (no FORKID, or the CHRONICLE bit) serializes the whole
/// transaction (bsv-rs 0.4.4's named risk), so an input's cost grows with
/// its transaction and a count of inputs alone bounds nothing there: 4,000
/// such inputs cost 1.39 s native release, 347 us each. Ten billion is about
/// 4.8 s of that work native (2.1 billion weighed a second, measured); a
/// transaction under 500 KB is held by the count first. A slice, not a bound.
pub const SCRIPT_WEIGHT_PER_PASS: u64 = 10_000_000_000;

/// Default LOCAL work per input: reached opcodes plus bytes fed to hashes.
/// This declines evaluation and says nothing about network validity.
pub const DEFAULT_WORK_UNITS: u64 = 10_000_000;

/// LOCAL memory budget per input, in bytes per stack (bsv-rs 0.8.14
/// `StreamVerifier::set_memory_limit`): the most an unproven input's scripts
/// may hold on one stack while the door runs them. One million bytes. bsv-rs's
/// GHSA-7vx5-cf5p-5c48 asks a host for a budget at or below a sixteenth of its
/// memory ceiling (8,000,000 bytes for a 128 MB isolate), because the
/// interpreter's heaviest step works in a multiple of the budget. The door
/// runs in the Worker and in the `MessageHub` object, and the isolate holds
/// the request and the relay's own state beside the verifier: a
/// `/sendMessage` body of up to `SEND_BODY_BYTES` is held whole by the BRC-31
/// layer, and the relay holds at most two more of its size while it reads it
/// (`validation.rs`, an estimate on the host of under 40 MiB for the three).
/// So the door names a figure well under that ceiling. An ordinary payment's
/// scripts hold well under a kilobyte of stack, so no ordinary payment is near
/// it; a host that needs another figure names it here. An input whose stack
/// would pass it, or whose script's step is declined memory, is declined as a
/// resource bound (`SpendRefusal::Resource`): the payment is unverifiable,
/// answered 422 `ERR_PAYMENT_MEMORY` as a work decline is, and is not
/// accepted. Like the work budget, it is not cursor state and is set on every
/// reader, a resumed one included.
pub const STACK_MEMORY_BYTES: usize = 1_000_000;

/// The relay's build-time settings in wrangler.toml's `[limits]` (`build.rs`).
pub(crate) mod configured_limits {
    include!(concat!(env!("OUT_DIR"), "/work_limit.rs"));
}

/// The relay's build-time knob in `[limits] work_units` in wrangler.toml.
/// Rebuild after changing it. An absent knob uses the measured default.
pub fn work_units_per_input() -> u64 {
    configured_limits::WORK_UNITS.unwrap_or(DEFAULT_WORK_UNITS)
}

// ---------------------------------------------------------------------------
// The sources
// ---------------------------------------------------------------------------

/// A BEEF's bytes, a chunk at a time.
#[async_trait::async_trait(?Send)]
pub trait Chunks {
    /// The next chunk, `None` at the end, or why the source failed.
    async fn next(&mut self) -> Result<Option<Vec<u8>>, String>;
}

/// The inline payment transaction, in the shapes this server receives: a JSON
/// byte array (BRC-100), a hex string, or `{ "beef": <base64> }`. The value is
/// the request's own; nothing is decoded but the chunk being read.
#[derive(Debug, Clone, Copy)]
pub enum Carrier<'a> {
    Array(&'a [Value]),
    Hex(&'a str),
    Base64(&'a str),
}

impl<'a> Carrier<'a> {
    /// The carrier of `tx`, or `None` when it is none of the three shapes or
    /// does not decode (a byte above 255, a character outside the alphabet, a
    /// length no encoding has). The check keeps no decoded byte.
    pub fn of(tx: &'a Value) -> Option<Self> {
        let carrier = match tx {
            Value::Array(items) => {
                let bytes = |v: &Value| v.as_u64().is_some_and(|n| n <= 255);
                items.iter().all(bytes).then_some(Carrier::Array(items))?
            }
            Value::String(h) => {
                let hex = h.len() % 2 == 0 && h.bytes().all(|c| c.is_ascii_hexdigit());
                hex.then_some(Carrier::Hex(h))?
            }
            Value::Object(o) => Carrier::Base64(o.get("beef")?.as_str()?),
            _ => return None,
        };
        if let Carrier::Base64(b) = carrier {
            // The standard alphabet with padding, as before: each chunk but
            // the last is whole groups with no padding in it.
            if b.len() % 4 != 0 {
                return None;
            }
            let mut scratch = Vec::with_capacity(CHUNK);
            let groups = b.as_bytes().chunks(CHUNK / 3 * 4);
            let last = groups.len().saturating_sub(1);
            for (i, group) in groups.enumerate() {
                if i != last && group.contains(&b'=') {
                    return None;
                }
                scratch.clear();
                B64.decode_vec(group, &mut scratch).ok()?;
            }
        }
        Some(carrier)
    }

    /// The decoded length in bytes.
    pub fn len(&self) -> u64 {
        (match self {
            Carrier::Array(items) => items.len(),
            Carrier::Hex(h) => h.len() / 2,
            Carrier::Base64(b) => {
                b.len() / 4 * 3 - b.bytes().rev().take(2).filter(|c| *c == b'=').count()
            }
        }) as u64
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// At most `max` decoded bytes from the decoded offset `from`.
    pub fn bytes(&self, from: u64, max: usize) -> Vec<u8> {
        let from = from.min(self.len()) as usize;
        let take = max.min(self.len() as usize - from);
        match self {
            Carrier::Array(items) => items[from..from + take]
                .iter()
                .map(|v| v.as_u64().unwrap_or(0) as u8)
                .collect(),
            Carrier::Hex(h) => hex::decode(&h[2 * from..2 * (from + take)]).unwrap_or_default(),
            Carrier::Base64(b) => {
                let skip = from % 3;
                let first = from / 3 * 4;
                let groups = (skip + take).div_ceil(3) * 4;
                let end = (first + groups).min(b.len());
                let mut out = B64.decode(&b[first..end]).unwrap_or_default();
                out.drain(..skip.min(out.len()));
                out.truncate(take);
                out
            }
        }
    }

    /// The carrier's bytes from `from`, as chunks.
    pub fn chunks(&self, from: u64) -> CarrierChunks<'a> {
        CarrierChunks {
            carrier: *self,
            at: from,
        }
    }
}

/// An inline payment's bytes, decoded as they are asked for.
pub struct CarrierChunks<'a> {
    carrier: Carrier<'a>,
    at: u64,
}

#[async_trait::async_trait(?Send)]
impl Chunks for CarrierChunks<'_> {
    async fn next(&mut self) -> Result<Option<Vec<u8>>, String> {
        let chunk = self.carrier.bytes(self.at, CHUNK);
        self.at += chunk.len() as u64;
        Ok((!chunk.is_empty()).then_some(chunk))
    }
}

/// What the verifier reads from: the one chunk the door has fetched and not
/// yet handed over. Empty and not ended is `WouldBlock`: the door fetches the
/// next chunk and steps again (`BeefStream::next_element` keeps its decoder
/// across a failed read, bsv-rs 0.4.3 `beef_stream.rs:1570-1599`, and
/// `StreamVerifier::step` latches no verdict on one, `:2721-2748`).
#[derive(Clone, Default)]
struct Feed(Rc<RefCell<FeedState>>);

#[derive(Default)]
struct FeedState {
    chunks: VecDeque<Vec<u8>>,
    at: usize,
    ended: bool,
    /// The bytes handed to the verifier.
    taken: u64,
}

impl Feed {
    fn taken(&self) -> u64 {
        self.0.borrow().taken
    }

    fn push(&self, chunk: Vec<u8>) {
        self.0.borrow_mut().chunks.push_back(chunk);
    }

    fn end(&self) {
        self.0.borrow_mut().ended = true;
    }
}

impl Read for Feed {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let mut state = self.0.borrow_mut();
        loop {
            let at = state.at;
            match state.chunks.front() {
                Some(chunk) if at < chunk.len() => {
                    let n = out.len().min(chunk.len() - at);
                    out[..n].copy_from_slice(&chunk[at..at + n]);
                    state.at += n;
                    state.taken += n as u64;
                    return Ok(n);
                }
                Some(_) => {
                    state.chunks.pop_front();
                    state.at = 0;
                }
                None if state.ended => return Ok(0),
                None => return Err(ErrorKind::WouldBlock.into()),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The reading
// ---------------------------------------------------------------------------

/// The headers of the reading itself: every root is carried here and asked
/// afterwards (`roots_word`), in the six words' order. The reading's verdict
/// is on the structure and the spends; the door accepts nothing on it alone.
struct AskedAfter;

impl Headers for AskedAfter {
    fn carries(&self, _height: u64, _root: &Hash32) -> bool {
        true
    }
}

/// A slice of time for one request: the clock (milliseconds) and how long to
/// read before the cursor is saved.
pub struct Slice<'a> {
    pub clock: &'a dyn Fn() -> u64,
    pub millis: u64,
}

thread_local! {
    /// The elements a script-running reading has stepped on this thread.
    static SCRIPTED: Cell<u64> = const { Cell::new(0) };
}

/// The elements a script-running reading has stepped on this thread since it
/// started: every input of an unproven transaction among them was executed
/// against the output it spends. A count for the witnesses (a payment that
/// pays nothing runs no script), never a bound.
pub fn scripted_elements() -> u64 {
    SCRIPTED.with(Cell::get)
}

/// What one reading came to.
enum Reading {
    /// The structure is valid and every unproven spend is one its script
    /// allows; the cursor is the state at the stream's end, beside the
    /// subject the library's verdict names (the Atomic prefix's), if any.
    Valid(Cursor, Option<Hash32>),
    /// Invalid bytes, or a spend the interpreter refused.
    Refused(Verdict),
    /// The slice is spent; the cursor is the state between two elements, or,
    /// inside a transaction, the state before it and the input reached
    /// (`Cursor::input_reached`, bsv-rs 0.4.4).
    Paused(Cursor),
}

/// The two readings of a payment (0.4.4, bsv-low #591 H1). The structure
/// first: no script is run and no output kept (`StreamVerifier::
/// structure_only`, bsv-rs 0.4.3 `beef_stream.rs:2664-2671`), so the door can
/// judge the paying output before it pays for anything else. Then, for a
/// payment that pays, the scripts (`StreamVerifier::new`): every input of an
/// unproven transaction executed against the output it spends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pass {
    Structure,
    Scripts,
}

/// When a request's slice began: the slice, the clock's reading then, and the
/// inputs run since and their weight. One request's readings share it.
struct Since<'a> {
    slice: &'a Slice<'a>,
    started: u64,
    /// The inputs one request runs before it pauses (`Slices::inputs`).
    inputs: u64,
    ran: Cell<u64>,
    /// The weight they may carry (`Slices::weight`).
    weight: u64,
    weighed: Cell<u64>,
    work_units: u64,
}

impl<'a> Since<'a> {
    fn now(slices: &'a Slices<'a>) -> Self {
        Self {
            slice: &slices.time,
            started: (slices.time.clock)(),
            inputs: slices.inputs,
            ran: Cell::new(0),
            weight: slices.weight,
            weighed: Cell::new(0),
            work_units: slices.work_units,
        }
    }

    fn spent(&self) -> bool {
        self.ran.get() >= self.inputs
            || self.weighed.get() >= self.weight
            || (self.slice.clock)().saturating_sub(self.started) >= self.slice.millis
    }

    /// Asked between two inputs of a transaction (bsv-rs 0.4.4
    /// `StreamVerifier::step_until`): one more input has run, in a
    /// transaction of about `bytes`.
    fn spent_another(&self, bytes: u64) -> bool {
        self.ran.set(self.ran.get().saturating_add(1));
        self.weighed.set(self.weighed.get().saturating_add(bytes));
        self.spent()
    }
}

/// Reads `chunks` (positioned at the start, or at the cursor's offset) to a
/// verdict, or until the slice is spent. The slice is looked at when a chunk
/// is fetched, and the element in hand is then finished; and (0.4.4, bsv-rs
/// 0.4.4) between two inputs of a transaction whose scripts run, where the
/// reading pauses inside the transaction with at least one input run and the
/// cursor names the input reached. So every reading that fetches a chunk or
/// runs an input moves. A cursor resumes the pass it was saved in (the cursor
/// carries whether spends are checked) and, paused inside a transaction, its
/// scripts from the input reached, never from its first.
async fn read(
    from: Option<Cursor>,
    pass: Pass,
    chunks: &mut dyn Chunks,
    slice: Option<&Since<'_>>,
) -> Result<Reading, String> {
    let feed = Feed::default();
    let mut verifier = match (from, pass) {
        (Some(cursor), _) => StreamVerifier::resume(cursor, feed.clone(), AskedAfter),
        (None, Pass::Structure) => StreamVerifier::structure_only(feed.clone(), AskedAfter, None),
        (None, Pass::Scripts) => StreamVerifier::new(feed.clone(), AskedAfter, None),
    };
    // The work and memory budgets are local configuration, absent from the
    // cursor. Set them after every construction, every resumed reader too.
    verifier.set_work_limit(Some(
        slice.map_or_else(work_units_per_input, |since| since.work_units),
    ));
    verifier.set_memory_limit(Some(STACK_MEMORY_BYTES));
    // Where the element in hand began, in the bytes handed over: an input
    // weighs what was fetched since.
    let element_from = Cell::new(0u64);
    let mut between_inputs = || {
        let bytes = feed.taken() - element_from.get();
        slice.is_some_and(|since| since.spent_another(bytes))
    };
    let mut pause = false;
    loop {
        match verifier.step_until(&mut between_inputs) {
            Ok(Timed::Paused) => return Ok(Reading::Paused(verifier.cursor())),
            Ok(Timed::Progress(Progress::Stepped)) => {
                element_from.set(feed.taken());
                if pass == Pass::Scripts {
                    SCRIPTED.with(|n| n.set(n.get() + 1));
                }
                if pause {
                    return Ok(Reading::Paused(verifier.cursor()));
                }
            }
            Ok(Timed::Progress(Progress::Verdict(Verdict::Valid { subject, .. }))) => {
                return Ok(Reading::Valid(verifier.cursor(), subject))
            }
            Ok(Timed::Progress(Progress::Verdict(refused))) => {
                return Ok(Reading::Refused(refused))
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                pause |= slice.is_some_and(Since::spent);
                match chunks.next().await? {
                    Some(chunk) => feed.push(chunk),
                    None => feed.end(),
                }
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

// ---------------------------------------------------------------------------
// The words
// ---------------------------------------------------------------------------

/// The bytes a refusal names: the stream offset and the kind (one of the
/// reader's twenty, or `SpendRefused` at the offset of the input whose
/// spend the interpreter refused).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    pub offset: u64,
    pub kind: String,
}

/// The door's verdict: one of the six words; when the bytes are why, the
/// bytes; and on `Verified` the subject's txid (internal byte order), which
/// the hand-off keeps beside the bytes at rest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoorVerdict {
    pub word: PaymentVerdict,
    pub named: Option<Named>,
    pub subject: Option<Hash32>,
}

impl DoorVerdict {
    /// The subject's txid as it is displayed, when the payment is verified.
    pub fn txid(&self) -> Option<String> {
        self.subject.as_ref().map(display_hex)
    }
}

impl From<PaymentVerdict> for DoorVerdict {
    fn from(word: PaymentVerdict) -> Self {
        Self {
            word,
            named: None,
            subject: None,
        }
    }
}

/// The word on the roots with the subject it is about: named on `Verified`
/// and on no other word.
fn judged(word: PaymentVerdict, subject: Hash32) -> DoorVerdict {
    let subject = matches!(word, PaymentVerdict::Verified { .. }).then_some(subject);
    DoorVerdict {
        word,
        named: None,
        subject,
    }
}

/// The payment as the six words judge it: the output that is paid, the script
/// it must carry and the price.
#[derive(Debug, Clone, Copy)]
pub struct Terms<'a> {
    pub output_index: u32,
    pub expected_script: &'a [u8],
    pub required_satoshis: u64,
}

/// Why the door could not answer: neither says anything about the payment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DoorError {
    /// The bytes could not be read (the object store failed).
    Source(String),
    /// The door could not read back what it verified.
    Internal(String),
    /// The door's own refusal (0.8.12): it judges the paying output of the
    /// transaction written last, and the Atomic prefix names another. It
    /// says nothing of the bytes: they may be valid, and the door asks for
    /// them in this order: write the subject last. Both txids, display hex.
    SubjectNotLast { subject: String, last: String },
}

/// A refusal of the reading in the middleware's words, bsv-middleware-rs
/// 0.5.0's own (`src/payment_core.rs:122-196`): invalid bytes are
/// `InvalidBeef` with the offset and the kind (a transaction with no input or
/// no output is one), a spend the interpreter refused is `SpendRefused` at its input. Both
/// are the payer's side. A mining check with no tip is
/// `MiningContextUnavailable`, the server's side. The route's body names the
/// offset and the kind.
fn refusal_word(refused: Verdict) -> DoorVerdict {
    let (reason, named) = match refused {
        Verdict::Invalid {
            offset,
            kind,
            reason,
        } => (
            UnverifiableReason::InvalidBeef {
                offset,
                kind,
                reason,
            },
            Named {
                offset,
                kind: format!("{:?}", kind),
            },
        ),
        Verdict::SpendRefused {
            offset,
            txid,
            input,
            why,
        } => {
            // A resource decline names its resource: `Work`, or a memory
            // budget's (`Stack`, `AltStack`, `ElementSize`).
            let kind = match &why {
                SpendRefusal::Resource(limit) => format!("{:?}", limit.resource),
                _ => "SpendRefused".to_string(),
            };
            (
                UnverifiableReason::SpendRefused {
                    offset,
                    txid: display_hex(&txid),
                    input,
                    why,
                },
                Named { offset, kind },
            )
        }
        // bsv-rs 0.5.0: a mining check (finality, coinbase maturity) with no
        // tip to judge it is a decline of the server's, never the payer's
        // bytes; the middleware's own word for it (bsv-middleware-rs 0.5.0
        // `src/payment_core.rs:605-617`), named at the offset with the check.
        Verdict::Unverifiable {
            offset,
            txid,
            input,
            check,
        } => (
            UnverifiableReason::MiningContextUnavailable {
                offset,
                txid: display_hex(&txid),
                input,
                check,
            },
            Named {
                offset,
                kind: format!("{:?}", check),
            },
        ),
        // A reading that ended valid is no refusal: this cannot come back,
        // and is a refusal if it does.
        Verdict::Valid { .. } => (
            UnverifiableReason::MalformedTransaction("a valid reading refused".to_string()),
            Named {
                offset: 0,
                kind: "Valid".to_string(),
            },
        ),
    };
    DoorVerdict {
        word: PaymentVerdict::Unverifiable(reason),
        named: Some(named),
        subject: None,
    }
}

fn malformed(what: impl Into<String>) -> PaymentVerdict {
    PaymentVerdict::Unverifiable(UnverifiableReason::MalformedTransaction(what.into()))
}

/// The subject of a reading: the last raw transaction it folded, the offset
/// of its leading byte, and, when it is mined, the place in the BEEF of the
/// BUMP that proves it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Tip {
    txid: Hash32,
    at: u64,
    proof: Option<u64>,
}

/// The tip of a reading: the subject. bsv-rs's verifier does not hand out
/// the element it stepped, so this is read from the cursor's own bytes
/// (`Cursor::to_binary`, `beef_stream.rs:2772-2908` at 0.8.1: the magic
/// `BSC3`, the frame, then the index's `last_raw`, the same fields in the same
/// order as 0.4.4's `BSC1` up to `last_raw`; 0.5.0 renamed the magic when it
/// added the coinbase heights after them; a paused cursor appends after them,
/// and the door reads a tip only at a reading's end). After `last_raw` come
/// the index's BUMPs (height and root, by place) and its proven txids (each
/// level-0 txid and the earliest BUMP that carries it, sorted by txid): the
/// subject's entry there is the BUMP that proves it (0.5.6, W19). The door
/// holds the bytes it then fetches to this txid (`subject_raw`) and the BUMP
/// it fetches to its place (`bump_bytes`), so a cursor laid out otherwise is
/// an error here and never a wrong answer.
fn tip_of(cursor: &Cursor) -> Result<Option<Tip>, DoorError> {
    tip_in(&cursor.to_binary())
}

/// The tip in a cursor's bytes. 0.8.1's `BSC3` is 0.5.0 to 0.8.0's `BSC2`
/// up to the proven txids and differs only after them (the transactions'
/// flags, `:2838`, then the input count and the atomic walk's edges,
/// `:2869-2885`), which this does not read: a `BSC2` cursor reads here as
/// 0.8.1's `Cursor::from_binary` reads it (`:2929-2931`), as `BSC3` with no
/// edge.
fn tip_in(bin: &[u8]) -> Result<Option<Tip>, DoorError> {
    let short = || DoorError::Internal("the cursor's bytes are not the layout read".to_string());
    let mut at = 0usize;
    let mut take = |n: usize| {
        let slice = bin.get(at..at.checked_add(n)?);
        at += n;
        slice
    };
    let magic = take(4).ok_or_else(short)?;
    if magic != b"BSC3" && magic != b"BSC2" {
        return Err(short());
    }
    take(1).ok_or_else(short)?; // spends checked
    if take(1).ok_or_else(short)?[0] == 1 {
        take(32).ok_or_else(short)?; // the subject the caller named
    }
    take(8 + 8 + 1 + 4).ok_or_else(short)?; // the frame: offset, elements, phase, version
    if take(1).ok_or_else(short)?[0] == 1 {
        take(32).ok_or_else(short)?; // the prefix's subject
    }
    take(8 + 8 + 8 + 8).ok_or_else(short)?; // BUMPs left, transactions left, steps, work
    let (txid, subject_at) = match take(1).ok_or_else(short)?[0] {
        0 => return Ok(None),
        1 => {
            let mut txid = [0u8; 32];
            txid.copy_from_slice(take(32).ok_or_else(short)?);
            let mut le = [0u8; 8];
            le.copy_from_slice(take(8).ok_or_else(short)?);
            (txid, u64::from_le_bytes(le))
        }
        _ => return Err(short()),
    };
    let bumps = varint(bin, &mut at).ok_or_else(short)?;
    let width = usize::try_from(bumps)
        .ok()
        .and_then(|n| n.checked_mul(8 + 32))
        .ok_or_else(short)?;
    at = at.checked_add(width).ok_or_else(short)?; // the BUMPs' heights and roots
    let proven = varint(bin, &mut at).ok_or_else(short)?;
    let width = usize::try_from(proven)
        .ok()
        .and_then(|n| n.checked_mul(32 + 8))
        .ok_or_else(short)?;
    let entries = bin
        .get(at..at.checked_add(width).ok_or_else(short)?)
        .ok_or_else(short)?;
    let proof = entries
        .as_chunks::<{ 32 + 8 }>()
        .0
        .iter()
        .find(|entry| entry[..32] == txid)
        .map(|entry| u64::from_le_bytes(entry[32..].try_into().expect("eight bytes")));
    Ok(Some(Tip {
        txid,
        at: subject_at,
        proof,
    }))
}

/// A CompactSize at `at`, `at` moved past it.
fn varint(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let lead = *bytes.get(*at)?;
    let n = match lead {
        0xfd => 2,
        0xfe => 4,
        0xff => 8,
        _ => {
            *at += 1;
            return Some(lead as u64);
        }
    };
    let mut le = [0u8; 8];
    le[..n].copy_from_slice(bytes.get(*at + 1..*at + 1 + n)?);
    *at += 1 + n;
    Some(u64::from_le_bytes(le))
}

/// The length of the raw transaction (BRC-12) `bytes` starts with.
fn raw_tx_len(bytes: &[u8]) -> Option<usize> {
    fn skip(bytes: &[u8], at: &mut usize, n: u64) -> Option<()> {
        let end = at.checked_add(usize::try_from(n).ok()?)?;
        (end <= bytes.len()).then(|| *at = end)
    }
    let mut at = 0usize;
    skip(bytes, &mut at, 4)?;
    for _ in 0..varint(bytes, &mut at)? {
        skip(bytes, &mut at, 36)?;
        let script = varint(bytes, &mut at)?;
        skip(bytes, &mut at, script)?;
        skip(bytes, &mut at, 4)?;
    }
    for _ in 0..varint(bytes, &mut at)? {
        skip(bytes, &mut at, 8)?;
        let script = varint(bytes, &mut at)?;
        skip(bytes, &mut at, script)?;
    }
    skip(bytes, &mut at, 4)?;
    Some(at)
}

/// The subject's raw bytes out of the stream's tail (the bytes from the
/// subject's leading byte on), held to the txid the reading folded.
fn subject_raw(mut tail: Vec<u8>, txid: &Hash32) -> Result<Vec<u8>, DoorError> {
    let wrong = || DoorError::Internal("the subject read back is not the one verified".to_string());
    tail.truncate(raw_tx_len(&tail).ok_or_else(wrong)?);
    let hashed: Hash32 = sha256d(&tail);
    (hashed == *txid).then_some(tail).ok_or_else(wrong)
}

/// The middleware's output check on the subject: script first, then amount
/// (`verify_payment_output_only`, bsv-middleware-rs 0.4.1
/// `src/payment_core.rs:404-441`), over the subject's bytes as a byte source.
/// The subject is handed over as a BEEF of that one transaction, so a
/// transaction whose version word is a BEEF's is still read as a transaction;
/// a mined subject with the BUMP that proves it, at index 0 (0.5.6, W19), so
/// the middleware's frame reads it as the payer sent it: through 0.5.5 it had
/// no BUMP index, and a lone proven coinbase was refused `UnprovenCoinbase` at
/// offset 7 of the wrapper, bytes the payer never sent. The bytes are in
/// hand, so the source cannot fail; if it did, the word is the payer's:
/// nothing was read.
fn output_word(subject: &[u8], proof: Option<&[u8]>, terms: &Terms<'_>) -> PaymentVerdict {
    let bump = proof.unwrap_or_default();
    let mut beef = Vec::with_capacity(bump.len() + subject.len() + 8);
    beef.extend_from_slice(&[0x02, 0x00, 0xBE, 0xEF]);
    match proof {
        // No BUMP; one transaction, format 0 (no BUMP index).
        None => beef.extend_from_slice(&[0, 1, 0]),
        // One BUMP; one transaction, format 1, BUMP index 0.
        Some(bump) => {
            beef.push(1);
            beef.extend_from_slice(bump);
            beef.extend_from_slice(&[1, 1, 0]);
        }
    }
    beef.extend_from_slice(subject);
    verify_payment_output_only(
        &PaymentToVerify {
            output_index: terms.output_index,
            expected_script: terms.expected_script,
            required_satoshis: terms.required_satoshis,
        },
        &beef[..],
    )
    .unwrap_or_else(|e| malformed(e.to_string()))
}

/// A source's bytes from where it was opened, to its end or to `max`.
async fn gather(chunks: &mut dyn Chunks, max: u64) -> Result<Vec<u8>, DoorError> {
    let mut out = Vec::new();
    while (out.len() as u64) < max {
        match chunks.next().await.map_err(DoorError::Source)? {
            Some(chunk) => out.extend_from_slice(&chunk),
            None => break,
        }
    }
    out.truncate(usize::try_from(max).unwrap_or(usize::MAX));
    Ok(out)
}

/// The bytes of the BUMP at `place` of the BEEF, as the payer sent them: the
/// frame read again from the start (`BeefDecoder`, one BUMP in hand) to that
/// BUMP, then its bytes fetched by its offset and its length on the wire. The
/// reading already held the BUMP valid; one read back otherwise is the
/// door's error, never a word.
async fn bump_bytes<'o>(
    open: &impl AsyncFn(u64) -> Result<Box<dyn Chunks + 'o>, DoorError>,
    place: u64,
) -> Result<Vec<u8>, DoorError> {
    let wrong = || DoorError::Internal("the BUMP read back is not the one verified".to_string());
    let mut chunks = open(0).await?;
    let mut decoder = BeefDecoder::new();
    let mut seen = 0u64;
    let (offset, len) = 'found: loop {
        let chunk = chunks
            .next()
            .await
            .map_err(DoorError::Source)?
            .ok_or_else(wrong)?;
        let mut input = &chunk[..];
        loop {
            match decoder.next(&mut input).map_err(|_| wrong())? {
                Step::Element(Element::Bump(bump)) if seen == place => {
                    break 'found (bump.offset, bump.wire_len)
                }
                Step::Element(Element::Bump(_)) => seen += 1,
                Step::NeedMore => break,
                Step::Element(_) | Step::Done => return Err(wrong()),
            }
        }
    };
    drop(chunks);
    let bytes = gather(open(offset).await?.as_mut(), len).await?;
    (bytes.len() as u64 == len)
        .then_some(bytes)
        .ok_or_else(wrong)
}

/// The roots of a reading, each once, lowest height first.
fn roots_of(cursor: &Cursor) -> Vec<(u64, Hash32)> {
    let mut roots = cursor.index().roots().to_vec();
    roots.sort_unstable();
    roots.dedup();
    roots
}

/// What asking the roots came to.
enum Rooted {
    /// A word. `failed_at` is the place of the first root whose lookup could
    /// not answer, when that is the word.
    Word {
        word: PaymentVerdict,
        failed_at: Option<usize>,
    },
    /// The lookups of this request are spent at this root.
    Paused(usize),
}

/// Every root from `from` on asked of the header service (bsv-middleware-rs
/// 0.4.1 `src/payment_core.rs:617-652`): a root the header does not carry is
/// `RootMismatch` at once; a lookup that could not answer is remembered, the
/// rest are still asked, and the first such is the word; with every root
/// carried, `Verified`. One lookup per height.
async fn roots_word(
    roots: &[(u64, Hash32)],
    from: usize,
    lookups: Option<usize>,
    headers: &dyn HeaderService,
    satoshis: u64,
) -> Rooted {
    if roots.is_empty() {
        return Rooted::Word {
            word: PaymentVerdict::Unverifiable(UnverifiableReason::NoProof),
            failed_at: None,
        };
    }
    // A height no header can carry is refused before any root is asked
    // (bsv-middleware-rs 0.4.1 `src/payment_core.rs:620-622`). The roots are
    // sorted, so it is the last.
    if let Some((height, _)) = roots.last().filter(|(h, _)| u32::try_from(*h).is_err()) {
        return Rooted::Word {
            word: malformed(format!("a BUMP claims the block height {}", height)),
            failed_at: None,
        };
    }
    let mut answers: HashMap<u32, Result<String, HeaderLookupError>> = HashMap::new();
    let mut first_failure = None;
    for (place, (height, root)) in roots.iter().enumerate().skip(from) {
        let height = *height as u32;
        if !answers.contains_key(&height) {
            if lookups.is_some_and(|max| answers.len() >= max) {
                return Rooted::Paused(first_failure.map_or(place, |(at, _)| at));
            }
            answers.insert(height, headers.merkle_root_at(height).await);
        }
        let merkle_root = display_hex(root);
        match &answers[&height] {
            Ok(carried) if carried.eq_ignore_ascii_case(&merkle_root) => {}
            Ok(_) => {
                return Rooted::Word {
                    word: PaymentVerdict::RootMismatch {
                        height,
                        merkle_root,
                    },
                    failed_at: None,
                }
            }
            Err(HeaderLookupError(reason)) => {
                first_failure.get_or_insert((
                    place,
                    UnverifiableReason::HeaderLookupFailed {
                        height,
                        reason: reason.clone(),
                    },
                ));
            }
        }
    }
    match first_failure {
        Some((place, reason)) => Rooted::Word {
            word: PaymentVerdict::Unverifiable(reason),
            failed_at: Some(place),
        },
        None => Rooted::Word {
            word: PaymentVerdict::Verified { satoshis },
            failed_at: None,
        },
    }
}

/// Where `paid_by` takes the subject an Atomic prefix names: the library's
/// valid verdict, where the reading ended in hand (`Verdict::Valid`'s
/// subject, `None` for a bundle with no prefix); or the bundle's own first
/// bytes, where no reading ended in this request (the roots of a reading
/// saved in an earlier one).
#[derive(Debug, Clone, Copy)]
enum SubjectFrom {
    Verdict(Option<Hash32>),
    Prefix,
}

/// The Atomic BEEF prefix (BRC-95): four bytes, then the subject's txid.
const ATOMIC_PREFIX: [u8; 4] = [0x01, 0x01, 0x01, 0x01];

/// The subject an Atomic prefix names, read from the bundle's own first
/// bytes (BRC-95, a public wire format), when the bundle has one.
async fn prefix_subject<'o>(
    open: &impl AsyncFn(u64) -> Result<Box<dyn Chunks + 'o>, DoorError>,
) -> Result<Option<Hash32>, DoorError> {
    let lead = gather(open(0).await?.as_mut(), 36).await?;
    Ok(match (lead.get(..4), lead.get(4..36)) {
        (Some(magic), Some(txid)) if magic == ATOMIC_PREFIX => txid.try_into().ok(),
        _ => None,
    })
}

/// The proof the door hands on with its subject: the place of the BUMP that
/// proves it, as the reading lists it, except for a transaction of exactly
/// 64 bytes. The door does not take a subject of exactly 64 bytes as proven
/// by a path: it hands no proof on with it, and judges it as an unproven one.
fn proof_handed(tip: &Tip, raw: &[u8]) -> Option<u64> {
    const AMBIGUOUS_MERKLE_LEAF_LEN: usize = 64;
    tip.proof.filter(|_| raw.len() != AMBIGUOUS_MERKLE_LEAF_LEN)
}

/// The output word on the subject of a reading: the satoshis paid, or the
/// word that refuses the payment. `open` opens the stream's bytes from an
/// offset on: the subject is the last element, read from its leading byte to
/// the end; a mined subject's BUMP is read again from the start (0.5.6, W19).
///
/// The door judges the transaction written last. A bundle whose Atomic prefix
/// names another transaction (the subject `named` gives) is the door's own
/// refusal (0.8.12, `DoorError::SubjectNotLast`): write the subject last.
/// bsv-rs's `Beef::to_binary_atomic` and `@bsv/sdk`'s `Beef.toBinaryAtomic`
/// write the subject last. No honest writer is turned away: bsv-rs 0.8.15's
/// `Beef::to_binary_atomic` (`src/transaction/beef.rs:981`) puts the subject
/// last (`src/transaction/beef.rs:1068-1073`), and `@bsv/sdk`'s
/// `Beef.toBinaryAtomic` (bsv-blockchain/ts-stack 57c5f13,
/// `packages/sdk/src/transaction/Beef.ts:1210`) writes the subject's closure
/// in its sort, the subject last (`Beef.ts:385-388`, `:1390`). The refusal
/// goes when the door finds the subject by its txid, as the readers of both
/// libraries do.
async fn paid_by<'o>(
    cursor: &Cursor,
    named: SubjectFrom,
    terms: &Terms<'_>,
    open: impl AsyncFn(u64) -> Result<Box<dyn Chunks + 'o>, DoorError>,
) -> Result<Result<(Hash32, u64), PaymentVerdict>, DoorError> {
    let Some(tip) = tip_of(cursor)? else {
        return Ok(Err(PaymentVerdict::Unverifiable(
            UnverifiableReason::NoTransaction,
        )));
    };
    let subject = match named {
        SubjectFrom::Verdict(subject) => subject,
        SubjectFrom::Prefix => prefix_subject(&open).await?,
    };
    if let Some(subject) = subject {
        if subject != tip.txid {
            return Err(DoorError::SubjectNotLast {
                subject: display_hex(&subject),
                last: display_hex(&tip.txid),
            });
        }
    }
    let raw = subject_raw(
        gather(open(tip.at).await?.as_mut(), u64::MAX).await?,
        &tip.txid,
    )?;
    let proof = match proof_handed(&tip, &raw) {
        Some(place) => Some(bump_bytes(&open, place).await?),
        None => None,
    };
    Ok(match output_word(&raw, proof.as_deref(), terms) {
        PaymentVerdict::Verified { satoshis } => Ok((tip.txid, satoshis)),
        other => Err(other),
    })
}

/// The first half of the door on an inline payment: the structure, read with
/// no script run, and the paying output on its subject. `None` when the
/// payment pays (its scripts and roots are still to come); the refusal
/// otherwise. What a payment that pays nothing costs, and all it costs.
pub async fn judge_output_inline(
    carrier: &Carrier<'_>,
    terms: &Terms<'_>,
) -> Result<Option<DoorVerdict>, DoorError> {
    Ok(structure_and_output(carrier, terms).await?.err())
}

async fn structure_and_output<'c>(
    carrier: &Carrier<'c>,
    terms: &Terms<'_>,
) -> Result<Result<(Hash32, u64), DoorVerdict>, DoorError> {
    let (cursor, subject) = match read(None, Pass::Structure, &mut carrier.chunks(0), None)
        .await
        .map_err(DoorError::Source)?
    {
        Reading::Valid(cursor, subject) => (cursor, subject),
        Reading::Refused(refused) => return Ok(Err(refusal_word(refused))),
        Reading::Paused(_) => {
            return Err(DoorError::Internal(
                "a reading with no slice paused".to_string(),
            ))
        }
    };
    Ok(paid_by(
        &cursor,
        SubjectFrom::Verdict(subject),
        terms,
        async |at| -> Result<Box<dyn Chunks + 'c>, DoorError> {
            Ok(Box::new(carrier.chunks(at)) as Box<dyn Chunks + 'c>)
        },
    )
    .await?
    .map_err(DoorVerdict::from))
}

/// The structure of an inline payment alone (0.4.4, bsv-low #591 M3): what a
/// box that owes no delivery fee reads of a body it keeps unjudged. No
/// script, no root, no output. `None` when the bytes are a BEEF; the refusal
/// naming them otherwise.
pub async fn structure_inline(carrier: &Carrier<'_>) -> Result<Option<DoorVerdict>, DoorError> {
    match read(None, Pass::Structure, &mut carrier.chunks(0), None)
        .await
        .map_err(DoorError::Source)?
    {
        Reading::Valid(..) => Ok(None),
        Reading::Refused(refused) => Ok(Some(refusal_word(refused))),
        Reading::Paused(_) => Err(DoorError::Internal(
            "a reading with no slice paused".to_string(),
        )),
    }
}

/// The inline payment through the door, in one request: the bytes are in the
/// request and not at rest, so there is no cursor to come back to. The order
/// is the at-rest door's: the structure, the output, the scripts, the roots.
/// The route reads an inline payment so only where no bucket is bound; with
/// one it is spooled after its output and read at rest
/// (`payments::judge_delivery_inline_at_rest`).
pub async fn verify_inline(
    carrier: &Carrier<'_>,
    terms: &Terms<'_>,
    header_service: Option<&dyn HeaderService>,
) -> Result<DoorVerdict, DoorError> {
    let Some(headers) = header_service else {
        return Ok(PaymentVerdict::NoHeaderService.into());
    };
    // The structure and the output: no script runs before the output is
    // judged.
    let (txid, satoshis) = match structure_and_output(carrier, terms).await? {
        Ok(paid) => paid,
        Err(refused) => return Ok(refused),
    };
    // A payment that pays: its scripts, then its roots.
    let cursor = match read(None, Pass::Scripts, &mut carrier.chunks(0), None)
        .await
        .map_err(DoorError::Source)?
    {
        Reading::Valid(cursor, _) => cursor,
        Reading::Refused(refused) => return Ok(refusal_word(refused)),
        Reading::Paused(_) => {
            return Err(DoorError::Internal(
                "a reading with no slice paused".to_string(),
            ))
        }
    };
    match roots_word(&roots_of(&cursor), 0, None, headers, satoshis).await {
        Rooted::Word { word, .. } => Ok(judged(word, txid)),
        Rooted::Paused(_) => Err(DoorError::Internal(
            "the roots with no slice paused".to_string(),
        )),
    }
}

/// Where an inline payment is spooled before its scripts run (0.4.4,
/// bsv-low #591 H1): `<sender's identity key>/inline-<sha256 of the BEEF>.beef`.
/// The same request sent again names the same key, so it finds the bytes and
/// the door's state beside them and resumes; the key is the sender's prefix
/// (`beef_upload::key_is_owned_by`), and `/beef/upload-url` presigns only
/// `<uuid>.beef`, so no upload is ever at it.
pub async fn inline_spool_key(sender: &str, carrier: &Carrier<'_>) -> String {
    let mut sha = Sha256::new();
    let mut chunks = carrier.chunks(0);
    while let Ok(Some(chunk)) = chunks.next().await {
        sha.update(&chunk);
    }
    format!("{}/inline-{}.beef", sender, hex::encode(sha.finalize()))
}

// ---------------------------------------------------------------------------
// Bytes at rest
// ---------------------------------------------------------------------------

/// What tells one upload of an object from another: its size and its etag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stamp {
    pub size: u64,
    pub etag: String,
}

/// An object store holding a BEEF at rest and, beside it, the door's state.
/// The state is the verifier's own and is trusted as such: it lives under a
/// key the uploader of the BEEF cannot write (`state_key`).
#[async_trait::async_trait(?Send)]
pub trait BeefStore {
    /// The object's stamp, or `None` when there is no such object.
    async fn stamp(&self, key: &str) -> Result<Option<Stamp>, String>;
    /// The object's bytes from `from` to its end, as a stream. An object
    /// that is no longer the one `stamp` names is an error.
    async fn open(&self, key: &str, from: u64, stamp: &Stamp) -> Result<Box<dyn Chunks>, String>;
    /// The state saved under `key`.
    async fn load(&self, key: &str) -> Result<Option<Vec<u8>>, String>;
    async fn save(&self, key: &str, state: Vec<u8>) -> Result<(), String>;
    async fn clear(&self, key: &str) -> Result<(), String>;
}

/// Where the door keeps its state for the object at `key`. An upload key is
/// `<identity key>/<uuid>.beef` (`beef_upload::build_upload_key`), an identity
/// key is 66 hex characters, and `/beef/upload-url` presigns nothing else: no
/// uploader can write here.
pub fn state_key(key: &str) -> String {
    format!("door-state/{}", key)
}

/// The state's magic: `RMBD3` since 0.8.11, the release on bsv-rs 0.8.15.
/// The layout behind it is the one `RMBD2` named from 0.4.4 to 0.8.10: a
/// phase in place of 0.4.3's rooting flag. A state saved under another magic
/// (`RMBD2`, or 0.4.3's `RMBD1`) is no state, and its reading starts over.
const STATE_MAGIC: &[u8; 5] = b"RMBD3";

/// Where a reading at rest is (0.4.4, bsv-low #591 H1): the structure, then
/// (for a payment whose output pays) the scripts, then the roots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Structure,
    Scripts,
    Roots,
}

impl Phase {
    fn byte(self) -> u8 {
        match self {
            Phase::Structure => 0,
            Phase::Scripts => 1,
            Phase::Roots => 2,
        }
    }

    fn of(byte: u8) -> Option<Self> {
        [Phase::Structure, Phase::Scripts, Phase::Roots]
            .into_iter()
            .find(|phase| phase.byte() == byte)
    }

    /// The word a pending answer names it by.
    pub fn name(self) -> &'static str {
        match self {
            Phase::Structure => "structure",
            Phase::Scripts => "scripts",
            Phase::Roots => "roots",
        }
    }
}

/// The door's state for one object at rest.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Rest {
    /// The object the state is of.
    stamp: Stamp,
    phase: Phase,
    /// The roots asked and carried (`roots_of`'s order), in `Phase::Roots`.
    roots_asked: u64,
    cursor: Cursor,
}

impl Rest {
    fn to_binary(&self) -> Vec<u8> {
        let cursor = self.cursor.to_binary();
        let etag = self.stamp.etag.as_bytes();
        let mut out = Vec::with_capacity(32 + etag.len() + cursor.len());
        out.extend_from_slice(STATE_MAGIC);
        out.push(self.phase.byte());
        out.extend_from_slice(&self.stamp.size.to_le_bytes());
        out.extend_from_slice(&self.roots_asked.to_le_bytes());
        out.extend_from_slice(&(etag.len() as u32).to_le_bytes());
        out.extend_from_slice(etag);
        out.extend_from_slice(&cursor);
        out
    }

    /// The state from its bytes; anything else is no state, and the reading
    /// starts over. So is a state whose cursor is `BSC2` (bsv-rs 0.5.0 to
    /// 0.8.0): 0.8.1 reads it with none of the atomic walk's edges, and a
    /// reading resumed from it can refuse a valid payment.
    fn from_binary(bin: &[u8]) -> Option<Self> {
        let rest = bin.strip_prefix(STATE_MAGIC)?;
        let (head, rest) = rest.split_at_checked(1 + 8 + 8 + 4)?;
        let u64_at = |at: usize| u64::from_le_bytes(head[at..at + 8].try_into().unwrap());
        let etag_len = u32::from_le_bytes(head[17..21].try_into().unwrap()) as usize;
        let (etag, cursor) = rest.split_at_checked(etag_len)?;
        Some(Self {
            stamp: Stamp {
                size: u64_at(1),
                etag: String::from_utf8(etag.to_vec()).ok()?,
            },
            phase: Phase::of(head[0])?,
            roots_asked: u64_at(9),
            cursor: Cursor::from_binary(cursor)
                .ok()
                .filter(|_| !cursor.starts_with(b"BSC2"))?,
        })
    }
}

/// How far a pending verification has come.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    /// The reading the request paused in.
    pub phase: Phase,
    /// The elements read.
    pub elements: u64,
    /// Paused inside a transaction (0.4.4, bsv-rs 0.4.4): the input reached,
    /// the first whose script has not run; the transaction is the element
    /// after `elements` and starts at `offset`. `None` between two elements.
    pub input: Option<u32>,
    /// The bytes read, of `size`.
    pub offset: u64,
    pub size: u64,
    /// The roots asked and carried, of `roots` (0 of 0 while the bytes are
    /// still being read).
    pub roots_asked: u64,
    pub roots: u64,
}

/// What one request's work on an object at rest came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AtRest {
    /// A verdict; the state is gone, or kept at the roots when the header
    /// service could not answer.
    Done(DoorVerdict),
    /// The slice is spent and the state is saved: the same request again
    /// continues.
    Pending(Pending),
    /// There is no object at the key.
    NotFound,
}

/// One request's slices for an object at rest.
pub struct Slices<'a> {
    pub time: Slice<'a>,
    pub lookups: usize,
    /// The inputs whose scripts one request runs before it pauses
    /// (`SCRIPT_INPUTS_PER_PASS`), asked between two inputs as the clock is.
    pub inputs: u64,
    /// The weight those inputs may carry, each the bytes of its transaction
    /// (`SCRIPT_WEIGHT_PER_PASS`).
    pub weight: u64,
    /// LOCAL work per input, reapplied to the reader after every resume.
    pub work_units: u64,
}

/// The object at `key` through the door, for one slice: read from the saved
/// cursor (or the start) as a stream, never held whole; on a pause the cursor
/// is saved beside the object. A state of another upload of the object (a
/// different size or etag) is dropped and the reading starts over.
///
/// The order (0.4.4, bsv-low #591 H1): the structure is read to its end with
/// no script run, the paying output judged on the subject, and only a payment
/// that pays is read again for its scripts, then its roots. A body that pays
/// nothing costs one structural pass and no script.
pub async fn verify_at_rest(
    store: &dyn BeefStore,
    key: &str,
    terms: &Terms<'_>,
    header_service: Option<&dyn HeaderService>,
    slices: &Slices<'_>,
) -> Result<AtRest, DoorError> {
    verify_at_rest_stamped(store, key, terms, header_service, slices)
        .await
        .map(|(answer, _)| answer)
}

/// `verify_at_rest`, with the stamp of the object the door read (0.4.4,
/// bsv-low #591 L1): the bytes the verdict is about, which the hand-off holds
/// what it records to.
pub async fn verify_at_rest_stamped(
    store: &dyn BeefStore,
    key: &str,
    terms: &Terms<'_>,
    header_service: Option<&dyn HeaderService>,
    slices: &Slices<'_>,
) -> Result<(AtRest, Option<Stamp>), DoorError> {
    let Some(headers) = header_service else {
        return Ok((AtRest::Done(PaymentVerdict::NoHeaderService.into()), None));
    };
    let source = DoorError::Source;
    let Some(stamp) = store.stamp(key).await.map_err(source)? else {
        return Ok((AtRest::NotFound, None));
    };
    let read = stamp.clone();
    door_at_rest(store, key, terms, headers, slices, stamp)
        .await
        .map(|answer| (answer, Some(read)))
}

/// What the door made of an object at rest under a budget of bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Within {
    /// The object's stored length is over the budget: answered from its
    /// stamp alone, with no state loaded and no byte of it opened.
    Over(u64),
    /// The object was read, as `verify_at_rest_stamped` reads it.
    Read(AtRest, Option<Stamp>),
}

/// `verify_at_rest_stamped` under a budget of bytes (0.8.9): the object's
/// stored length, from the stamp the reading uses, is held to `budget` before
/// the door's saved state is loaded or a byte of the object is opened. An
/// object over it is `Within::Over` with its length; one at or under it is
/// read as before. With no header service named, the answer is
/// `PaymentVerdict::NoHeaderService` before the stamp is asked, whatever the
/// object's length, and no byte of it is read.
pub async fn verify_at_rest_within(
    store: &dyn BeefStore,
    key: &str,
    terms: &Terms<'_>,
    header_service: Option<&dyn HeaderService>,
    slices: &Slices<'_>,
    budget: u64,
) -> Result<Within, DoorError> {
    let Some(headers) = header_service else {
        return Ok(Within::Read(
            AtRest::Done(PaymentVerdict::NoHeaderService.into()),
            None,
        ));
    };
    let source = DoorError::Source;
    let Some(stamp) = store.stamp(key).await.map_err(source)? else {
        return Ok(Within::Read(AtRest::NotFound, None));
    };
    if stamp.size > budget {
        return Ok(Within::Over(stamp.size));
    }
    let read = stamp.clone();
    door_at_rest(store, key, terms, headers, slices, stamp)
        .await
        .map(|answer| Within::Read(answer, Some(read)))
}

async fn door_at_rest(
    store: &dyn BeefStore,
    key: &str,
    terms: &Terms<'_>,
    headers: &dyn HeaderService,
    slices: &Slices<'_>,
    stamp: Stamp,
) -> Result<AtRest, DoorError> {
    let source = DoorError::Source;
    let since = Since::now(slices);
    let state_key = state_key(key);
    let saved = store
        .load(&state_key)
        .await
        .map_err(source)?
        .and_then(|bin| Rest::from_binary(&bin))
        .filter(|rest| rest.stamp == stamp);
    let (mut phase, mut from, mut roots_asked) = match saved {
        Some(rest) => (rest.phase, Some(rest.cursor), rest.roots_asked as usize),
        None => (Phase::Structure, None, 0),
    };
    // The subject alone is read again, one element; a mined subject's BUMP,
    // one BUMP in hand.
    let subject = async |at: u64| -> Result<Box<dyn Chunks>, DoorError> {
        store.open(key, at, &stamp).await.map_err(source)
    };
    let pause = async |phase: Phase, cursor: Cursor, roots_asked: u64, roots: u64| {
        let pending = Pending {
            phase,
            elements: cursor.elements_read(),
            input: cursor.input_reached(),
            offset: cursor.offset(),
            size: stamp.size,
            roots_asked,
            roots,
        };
        let rest = Rest {
            stamp: stamp.clone(),
            phase,
            roots_asked,
            cursor,
        };
        store
            .save(&state_key, rest.to_binary())
            .await
            .map_err(source)?;
        Ok(AtRest::Pending(pending))
    };
    let done = async |verdict: DoorVerdict| {
        store.clear(&state_key).await.map_err(source)?;
        Ok(AtRest::Done(verdict))
    };
    // The door's own refusal ends the reading as a verdict does: its state
    // goes, and the same bytes again are read afresh.
    let asked = async |answer: Result<Result<(Hash32, u64), PaymentVerdict>, DoorError>| {
        if let Err(DoorError::SubjectNotLast { .. }) = &answer {
            store.clear(&state_key).await.map_err(source)?;
        }
        answer
    };
    // The output word, when this request judged it.
    let mut known = None;
    // The subject the library's verdict names, when a reading ended valid in
    // this request.
    let mut named = SubjectFrom::Prefix;
    while phase != Phase::Roots {
        let pass = match phase {
            Phase::Structure => Pass::Structure,
            _ => Pass::Scripts,
        };
        let offset = from.as_ref().map_or(0, Cursor::offset);
        let mut chunks = store.open(key, offset, &stamp).await.map_err(source)?;
        match read(from.take(), pass, chunks.as_mut(), Some(&since))
            .await
            .map_err(source)?
        {
            Reading::Refused(refused) => return done(refusal_word(refused)).await,
            Reading::Paused(cursor) => return pause(phase, cursor, 0, 0).await,
            Reading::Valid(cursor, verdict) if phase == Phase::Structure => {
                // The output, before a script runs.
                let named = SubjectFrom::Verdict(verdict);
                match asked(paid_by(&cursor, named, terms, &subject).await).await? {
                    Ok(paid) => known = Some(paid),
                    Err(word) => return done(word.into()).await,
                }
                phase = Phase::Scripts;
            }
            Reading::Valid(cursor, verdict) => {
                phase = Phase::Roots;
                from = Some(cursor);
                roots_asked = 0;
                named = SubjectFrom::Verdict(verdict);
            }
        }
    }
    let cursor = from.ok_or_else(|| DoorError::Internal("the roots with no reading".into()))?;
    let (txid, satoshis) = match known {
        Some(paid) => paid,
        None => match asked(paid_by(&cursor, named, terms, &subject).await).await? {
            Ok(paid) => paid,
            Err(word) => return done(word.into()).await,
        },
    };
    let roots = roots_of(&cursor);
    match roots_word(&roots, roots_asked, Some(slices.lookups), headers, satoshis).await {
        Rooted::Paused(place) => {
            pause(Phase::Roots, cursor, place as u64, roots.len() as u64).await
        }
        Rooted::Word {
            word,
            failed_at: Some(place),
        } => {
            // A header service that could not answer keeps the state at the
            // roots: the retry does not read the bytes again.
            pause(Phase::Roots, cursor, place as u64, roots.len() as u64).await?;
            Ok(AtRest::Done(judged(word, txid)))
        }
        Rooted::Word { word, .. } => done(judged(word, txid)).await,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use bsv_rs::transaction::Kind;
    use serde_json::json;
    use std::cell::Cell;
    use std::sync::Mutex;

    pub(crate) fn varint(n: u64, out: &mut Vec<u8>) {
        match n {
            0..=0xfc => out.push(n as u8),
            0xfd..=0xffff => {
                out.push(0xfd);
                out.extend_from_slice(&(n as u16).to_le_bytes());
            }
            _ => {
                out.push(0xfe);
                out.extend_from_slice(&(n as u32).to_le_bytes());
            }
        }
    }

    /// One input spending `prev:0`, one output of `satoshis` at `script`.
    fn raw_tx(prev: &Hash32, satoshis: u64, script: &[u8]) -> Vec<u8> {
        let mut t = Vec::new();
        t.extend_from_slice(&1u32.to_le_bytes());
        t.push(1);
        t.extend_from_slice(prev);
        t.extend_from_slice(&0u32.to_le_bytes());
        t.push(0);
        t.extend_from_slice(&u32::MAX.to_le_bytes());
        t.push(1);
        t.extend_from_slice(&satoshis.to_le_bytes());
        varint(script.len() as u64, &mut t);
        t.extend_from_slice(script);
        t.extend_from_slice(&0u32.to_le_bytes());
        t
    }

    fn txid(raw: &[u8]) -> Hash32 {
        sha256d(raw)
    }

    const PAID: &[u8] = &[0x51; 25];
    /// The script of an output a later link spends: `OP_TRUE`, which an
    /// empty unlocking script satisfies. The door runs the scripts.
    const SPENT: &[u8] = &[0x51];
    const FEE: u64 = 100;
    const HEIGHT: u32 = 850_000;

    fn terms() -> Terms<'static> {
        Terms {
            output_index: 0,
            expected_script: PAID,
            required_satoshis: FEE,
        }
    }

    /// A BEEF V2: one one-leaf BUMP per `(height, txid)`, then the
    /// transactions, each with the BUMP that proves it or none; the Atomic
    /// prefix when `atomic` names the subject.
    fn beef(
        bumps: &[(u32, Hash32)],
        txs: &[(Option<u8>, Vec<u8>)],
        atomic: Option<Hash32>,
    ) -> Vec<u8> {
        let mut b = Vec::new();
        if let Some(subject) = atomic {
            b.extend_from_slice(&0x0101_0101u32.to_le_bytes());
            b.extend_from_slice(&subject);
        }
        b.extend_from_slice(&0xEFBE_0002u32.to_le_bytes());
        varint(bumps.len() as u64, &mut b);
        for (height, leaf) in bumps {
            b.push(0xfe);
            b.extend_from_slice(&height.to_le_bytes());
            b.extend_from_slice(&[1, 1, 0, 2]); // height 1, one leaf, offset 0, a txid
            b.extend_from_slice(leaf);
        }
        varint(txs.len() as u64, &mut b);
        for (bump, raw) in txs {
            match bump {
                Some(index) => b.extend_from_slice(&[1, *index]),
                None => b.push(0),
            }
            b.extend_from_slice(raw);
        }
        b
    }

    /// An Atomic BEEF of `links` transactions, the oldest proven at `HEIGHT`,
    /// the last paying `FEE` to `PAID`; and the oldest's txid (the root).
    fn chain(links: usize) -> (Vec<u8>, Hash32) {
        let mut txs = Vec::new();
        let mut prev = [0x11u8; 32];
        for i in 0..links {
            let raw = if i + 1 == links {
                raw_tx(&prev, FEE, PAID)
            } else {
                raw_tx(&prev, 1_000, SPENT)
            };
            prev = txid(&raw);
            txs.push((if i == 0 { Some(0) } else { None }, raw));
        }
        let oldest = txid(&txs[0].1);
        (beef(&[(HEIGHT, oldest)], &txs, Some(prev)), oldest)
    }

    /// Roots by height; a height with none could not be looked up. Counts
    /// what it is asked.
    struct Roots {
        roots: HashMap<u32, Hash32>,
        asked: Mutex<Vec<u32>>,
    }

    impl Roots {
        fn of(roots: &[(u32, Hash32)]) -> Self {
            Self {
                roots: roots.iter().copied().collect(),
                asked: Mutex::new(Vec::new()),
            }
        }

        fn asked(&self) -> Vec<u32> {
            self.asked.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl HeaderService for Roots {
        async fn merkle_root_at(&self, height: u32) -> Result<String, HeaderLookupError> {
            self.asked.lock().unwrap().push(height);
            self.roots
                .get(&height)
                .map(display_hex)
                .ok_or_else(|| HeaderLookupError(format!("no header at {height}")))
        }
    }

    fn shapes(bytes: &[u8]) -> [Value; 3] {
        [
            json!(bytes),
            json!(hex::encode(bytes)),
            json!({ "beef": B64.encode(bytes) }),
        ]
    }

    // ---- the carrier ----

    #[test]
    fn a_carrier_reads_the_same_bytes_from_every_offset_in_each_shape() {
        let bytes: Vec<u8> = (0..=255u8).cycle().take(1_000).collect();
        for tx in shapes(&bytes) {
            let carrier = Carrier::of(&tx).expect("a carrier");
            assert_eq!(carrier.len(), 1_000);
            for from in 0..=1_000usize {
                for max in [0, 1, 2, 3, 4, 7, 1_000] {
                    let want = &bytes[from..(from + max).min(1_000)];
                    assert_eq!(carrier.bytes(from as u64, max), want, "{from} {max}");
                }
            }
        }
    }

    #[test]
    fn a_carrier_of_every_padding_decodes() {
        for n in 0..=7usize {
            let bytes = vec![0xabu8; n];
            for tx in shapes(&bytes) {
                let carrier = Carrier::of(&tx).expect("a carrier");
                assert_eq!(carrier.bytes(0, usize::MAX), bytes);
            }
        }
    }

    #[test]
    fn what_does_not_decode_is_no_carrier() {
        let long = "A".repeat(CHUNK / 3 * 4);
        for tx in [
            json!([0, 256]),
            json!([0, -1]),
            json!([0, "1"]),
            json!("abc"),
            json!("zz"),
            json!({ "beef": "AAA" }),
            json!({ "beef": "A!AA" }),
            json!({ "beef": format!("AA=={long}") }),
            json!({ "beef": 7 }),
            json!({ "tx": "00" }),
            json!(7),
            Value::Null,
        ] {
            assert!(Carrier::of(&tx).is_none(), "{tx}");
        }
    }

    #[tokio::test]
    async fn a_carrier_is_handed_out_in_chunks() {
        let bytes = vec![7u8; 3 * CHUNK + 5];
        let tx = json!(hex::encode(&bytes));
        let carrier = Carrier::of(&tx).unwrap();
        let mut chunks = carrier.chunks(0);
        let mut sizes = Vec::new();
        while let Some(chunk) = chunks.next().await.unwrap() {
            sizes.push(chunk.len());
        }
        assert_eq!(sizes, [CHUNK, CHUNK, CHUNK, 5]);
    }

    // ---- the subject ----

    #[test]
    fn the_length_of_a_raw_transaction_is_read_from_its_fields() {
        let raw = raw_tx(&[9; 32], 5, PAID);
        assert_eq!(raw_tx_len(&raw), Some(raw.len()));
        let mut followed = raw.clone();
        followed.extend_from_slice(&[1, 2, 3]);
        assert_eq!(raw_tx_len(&followed), Some(raw.len()));
        for cut in 0..raw.len() {
            assert_eq!(raw_tx_len(&raw[..cut]), None, "cut at {cut}");
        }
        // A count no bytes could fill is no transaction, and reserves nothing.
        let mut huge = 1u32.to_le_bytes().to_vec();
        huge.extend_from_slice(&[0xff; 9]);
        assert_eq!(raw_tx_len(&huge), None);
    }

    #[tokio::test]
    async fn the_tip_of_a_reading_is_the_subject_and_where_it_starts() {
        let (bytes, _) = chain(5);
        let tx = json!(hex::encode(&bytes));
        let carrier = Carrier::of(&tx).unwrap();
        let Reading::Valid(cursor, _) = read(None, Pass::Scripts, &mut carrier.chunks(0), None)
            .await
            .unwrap()
        else {
            panic!("a valid chain");
        };
        let Tip {
            txid: subject,
            at,
            proof,
        } = tip_of(&cursor).unwrap().expect("a tip");
        assert_eq!(proof, None, "the subject is unproven");
        let raw = raw_tx(&[0; 32], FEE, PAID).len();
        assert_eq!(at as usize, bytes.len() - raw);
        assert_eq!(subject, txid(&bytes[at as usize..]));
        assert_eq!(&subject[..], &bytes[4..36], "the prefix's subject");
        assert_eq!(
            subject_raw(bytes[at as usize..].to_vec(), &subject).unwrap(),
            &bytes[at as usize..]
        );
        // Bytes that are not the subject are an error, never an answer.
        assert!(subject_raw(bytes[at as usize - 1..].to_vec(), &subject).is_err());
    }

    /// 0.8.1's cursor (`BSC3`) at every resume point of a reading, and the
    /// same cursor as 0.8.0 wrote it (`BSC2`: no input count and no edges),
    /// built the way bsv-rs 0.8.1's `a_bsc2_cursor_reads_as_bsc3_with_no_edges`
    /// builds it. The tip read from either is the last transaction read,
    /// at its leading byte, with the BUMP that proves it when it is proven.
    #[test]
    fn the_tip_of_a_bsc3_cursor_and_of_its_bsc2_form_at_every_resume_point() {
        let links = 5;
        let (bytes, _) = chain(links);
        let mut reader = StreamVerifier::new(bytes.as_slice(), AskedAfter, None);
        assert!(tip_in(&reader.cursor().to_binary()).unwrap().is_none());
        // The BUMP, then each link.
        assert!(matches!(reader.step().unwrap(), Progress::Stepped));
        let mut last = 0u64;
        for read in 1..=links {
            if let Progress::Verdict(verdict) = reader.step().unwrap() {
                assert!(verdict.is_valid(), "link {read}: {verdict:?}");
            }
            let stored = reader.cursor().to_binary();
            assert_eq!(&stored[..4], b"BSC3");
            let tip = tip_in(&stored).unwrap().expect("a tip");
            let at = tip.at as usize;
            let len = raw_tx_len(&bytes[at..]).expect("a transaction");
            assert_eq!(tip.txid, txid(&bytes[at..at + len]), "link {read}");
            assert!(tip.at > last, "link {read}");
            last = tip.at;
            assert_eq!(tip.proof, (read == 1).then_some(0), "link {read}");
            assert_eq!(
                tip_of(&Cursor::from_binary(&stored).unwrap()).unwrap(),
                Some(tip.clone())
            );
            // Between two elements: the input count, one edge list per link
            // read (txid, count, its one prev), then `wanted`, absent.
            let tail = 8 + 1 + read * (32 + 1 + 32) + 1;
            let edges = &stored[stored.len() - tail..];
            assert_eq!(edges[..8], (read as u64).to_le_bytes(), "link {read}");
            assert_eq!(edges[8] as usize, read, "link {read}");
            assert_eq!(edges[tail - 1], 0, "link {read}");
            let mut bsc2 = b"BSC2".to_vec();
            bsc2.extend_from_slice(&stored[4..stored.len() - tail]);
            bsc2.push(0);
            assert_eq!(tip_in(&bsc2).unwrap(), Some(tip.clone()), "link {read}");
            let resumed = Cursor::from_binary(&bsc2).expect("0.8.1 reads BSC2");
            assert_eq!(tip_of(&resumed).unwrap(), Some(tip), "link {read}");
        }
        assert_eq!(
            last as usize,
            bytes.len() - raw_tx(&[0; 32], FEE, PAID).len()
        );
        // Any other leading word is no layout this reads.
        let mut other = reader.cursor().to_binary();
        other[..4].copy_from_slice(b"BSC1");
        assert!(tip_in(&other).is_err());
    }

    // ---- the inline door ----

    async fn inline(bytes: &[u8], headers: &Roots) -> DoorVerdict {
        let mut answers = Vec::new();
        for tx in shapes(bytes) {
            let carrier = Carrier::of(&tx).unwrap();
            answers.push(
                verify_inline(&carrier, &terms(), Some(headers))
                    .await
                    .unwrap(),
            );
        }
        assert!(answers.iter().all(|a| *a == answers[0]), "{answers:?}");
        answers.remove(0)
    }

    #[tokio::test]
    async fn a_valid_chain_is_verified_and_its_root_asked_once() {
        let (bytes, root) = chain(300);
        let headers = Roots::of(&[(HEIGHT, root)]);
        let verdict = inline(&bytes, &headers).await;
        assert_eq!(verdict.word, PaymentVerdict::Verified { satoshis: FEE });
        // The subject is named: the txid the Atomic prefix carries.
        assert_eq!(
            verdict.subject.as_ref().map(|t| &t[..]),
            Some(&bytes[4..36])
        );
        assert_eq!(headers.asked(), [HEIGHT; 3], "once per shape");
    }

    #[tokio::test]
    async fn the_words_come_in_the_middlewares_order() {
        let (bytes, root) = chain(3);
        // No header service before anything is read.
        let tx = json!("zz00");
        assert!(Carrier::of(&tx).is_none());
        let good = json!(hex::encode(&bytes));
        let carrier = Carrier::of(&good).unwrap();
        assert_eq!(
            verify_inline(&carrier, &terms(), None).await.unwrap(),
            PaymentVerdict::NoHeaderService.into()
        );
        // The output before the roots: a wrong script and an underpayment
        // ask the header service nothing, even with a wrong root.
        let wrong_root = Roots::of(&[(HEIGHT, [0; 32])]);
        for (asked, word) in [
            (
                Terms {
                    expected_script: &[0x52; 25],
                    ..terms()
                },
                "WrongScript",
            ),
            (
                Terms {
                    required_satoshis: FEE + 1,
                    ..terms()
                },
                "Underpaid",
            ),
            (
                Terms {
                    output_index: 1,
                    ..terms()
                },
                "Unverifiable(OutputMissing",
            ),
        ] {
            let verdict = verify_inline(&carrier, &asked, Some(&wrong_root))
                .await
                .unwrap();
            assert!(
                format!("{:?}", verdict.word).starts_with(word),
                "{verdict:?}"
            );
            assert_eq!(verdict.named, None);
        }
        assert!(wrong_root.asked().is_empty());
        // Then the roots: a root the header does not carry, a lookup that
        // could not answer.
        assert_eq!(
            verify_inline(&carrier, &terms(), Some(&wrong_root))
                .await
                .unwrap(),
            PaymentVerdict::RootMismatch {
                height: HEIGHT,
                merkle_root: display_hex(&root)
            }
            .into()
        );
        let no_header = Roots::of(&[]);
        assert_eq!(
            verify_inline(&carrier, &terms(), Some(&no_header))
                .await
                .unwrap(),
            PaymentVerdict::Unverifiable(UnverifiableReason::HeaderLookupFailed {
                height: HEIGHT,
                reason: format!("no header at {HEIGHT}")
            })
            .into()
        );
    }

    #[tokio::test]
    async fn invalid_bytes_are_refused_naming_the_offset_and_the_kind() {
        let (bytes, root) = chain(4);
        let headers = Roots::of(&[(HEIGHT, root)]);
        let named = |offset: u64, kind: &str| {
            Some(Named {
                offset,
                kind: kind.to_string(),
            })
        };
        // The word is bsv-middleware-rs 0.4.1's `InvalidBeef`, its offset and
        // kind the ones the body names.
        let invalid = |word: &PaymentVerdict, offset: u64, kind: Kind| {
            assert!(
                matches!(
                    word,
                    PaymentVerdict::Unverifiable(UnverifiableReason::InvalidBeef {
                        offset: at,
                        kind: k,
                        ..
                    }) if *at == offset && *k == kind
                ),
                "{word:?} is not InvalidBeef at {offset}, {kind:?}"
            )
        };
        // A raw transaction is not a BEEF: its version word is the byte named.
        let raw = raw_tx(&[9; 32], FEE, PAID);
        let verdict = inline(&raw, &headers).await;
        assert_eq!(verdict.named, named(0, "BadVersion"));
        invalid(&verdict.word, 0, Kind::BadVersion);
        // Nothing at all.
        assert_eq!(inline(&[], &headers).await.named, named(0, "Truncated"));
        // One byte after the frame.
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            inline(&trailing, &headers).await.named,
            named(bytes.len() as u64, "TrailingBytes")
        );
        // A tree height of 65 at the BUMP's height byte.
        let mut tall = bytes.clone();
        let tree_height_at = 4 + 32 + 4 + 1 + 5;
        assert_eq!(tall[tree_height_at], 1);
        tall[tree_height_at] = 65;
        assert_eq!(
            inline(&tall, &headers).await.named,
            named(tree_height_at as u64, "TreeHeightOver64")
        );
        // A subject that is not the prefix's.
        let mut other = bytes.clone();
        other[4] ^= 1;
        let verdict = inline(&other, &headers).await;
        assert_eq!(verdict.named, named(4, "SubjectMissing"));
        invalid(&verdict.word, 4, Kind::SubjectMissing);
        // The payment alone: its input names no element.
        let alone = raw_tx(&[9; 32], FEE, PAID);
        let alone = beef(&[], &[(None, alone.clone())], Some(txid(&alone)));
        let verdict = inline(&alone, &headers).await;
        assert_eq!(
            verdict.named,
            named(4 + 32 + 4 + 2 + 1 + 5, "InputNamesNoElement")
        );
        invalid(
            &verdict.word,
            4 + 32 + 4 + 2 + 1 + 5,
            Kind::InputNamesNoElement,
        );
        assert!(headers.asked().is_empty(), "no refusal asked a root");
    }

    #[tokio::test]
    async fn a_height_beyond_the_headers_is_refused_before_any_root_is_asked() {
        // bsv-middleware-rs 0.4.1 refuses a BUMP whose height no header can
        // carry before it asks any root (`src/payment_core.rs:620-622`), so a
        // lower root the header service does not carry is never the word.
        let beyond = u64::from(u32::MAX) + 1;
        let headers = Roots::of(&[(HEIGHT, [7; 32])]);
        let rooted = roots_word(
            &[(HEIGHT as u64, [8; 32]), (beyond, [9; 32])],
            0,
            None,
            &headers,
            FEE,
        )
        .await;
        let Rooted::Word { word, failed_at } = rooted else {
            panic!("no lookup budget was set, so nothing pauses");
        };
        assert_eq!(
            word,
            malformed(format!("a BUMP claims the block height {}", beyond))
        );
        assert_eq!(failed_at, None);
        assert!(headers.asked().is_empty(), "no root was asked");
    }

    #[tokio::test]
    async fn a_transaction_with_no_input_is_refused_naming_it_and_asks_nothing() {
        let headers = Roots::of(&[]);
        // A transaction with no input names nothing a BEEF would have to
        // carry. Until bsv-rs 0.4.1 its structure was valid with nothing in
        // it proven (`NoProof` here); it is invalid bytes, named at its
        // leading byte: behind the prefix and the version (40), the two
        // counts and its format byte.
        let mut minted = 1u32.to_le_bytes().to_vec();
        minted.extend_from_slice(&[0, 1]);
        minted.extend_from_slice(&FEE.to_le_bytes());
        minted.push(PAID.len() as u8);
        minted.extend_from_slice(PAID);
        minted.extend_from_slice(&0u32.to_le_bytes());
        let unproven = beef(&[], &[(None, minted.clone())], Some(txid(&minted)));
        let verdict = inline(&unproven, &headers).await;
        assert_eq!(
            verdict.named,
            Some(Named {
                offset: 43,
                kind: "NoInputs".to_string()
            })
        );
        assert!(matches!(
            verdict.word,
            PaymentVerdict::Unverifiable(UnverifiableReason::InvalidBeef {
                offset: 43,
                kind: Kind::NoInputs,
                ..
            })
        ));
        // No transaction at all.
        let empty = beef(&[], &[], None);
        assert_eq!(
            inline(&empty, &headers).await,
            PaymentVerdict::Unverifiable(UnverifiableReason::NoTransaction).into()
        );
        assert!(headers.asked().is_empty());
    }

    #[tokio::test]
    async fn a_transaction_with_no_output_is_refused_naming_it_and_asks_nothing() {
        let headers = Roots::of(&[]);
        // A transaction with no output is no transaction, as one with no
        // input (bsv-rs 0.4.3, #59; the node's `voutEmpty`). Here it spends
        // a proven parent's `OP_TRUE` with an empty unlock, so its input and
        // its spend are sound and the one thing wrong is the count. Through
        // bsv-rs 0.4.2 the reader read it as valid and the door went on to
        // its words; it is invalid bytes, named at its leading byte.
        let parent = raw_tx(&[0x11; 32], 1_000, SPENT);
        let mut spent = 1u32.to_le_bytes().to_vec();
        spent.push(1);
        spent.extend_from_slice(&txid(&parent));
        spent.extend_from_slice(&0u32.to_le_bytes());
        spent.push(0);
        spent.extend_from_slice(&u32::MAX.to_le_bytes());
        spent.push(0);
        spent.extend_from_slice(&0u32.to_le_bytes());
        let bytes = beef(
            &[(HEIGHT, txid(&parent))],
            &[(Some(0), parent), (None, spent.clone())],
            Some(txid(&spent)),
        );
        let offset = (bytes.len() - spent.len()) as u64;
        let verdict = inline(&bytes, &headers).await;
        assert_eq!(
            verdict.named,
            Some(Named {
                offset,
                kind: "NoOutputs".to_string()
            })
        );
        match verdict.word {
            PaymentVerdict::Unverifiable(UnverifiableReason::InvalidBeef {
                offset: at,
                kind,
                ..
            }) => assert_eq!((at, format!("{kind:?}")), (offset, "NoOutputs".into())),
            word => panic!("invalid bytes expected, got {word:?}"),
        }
        assert!(headers.asked().is_empty(), "no root was asked");
    }

    // ---- bytes at rest ----

    /// An object store in memory. Counts the bytes it hands out and keeps
    /// the largest single run it was asked for from one offset.
    #[derive(Default)]
    pub(crate) struct MemStore {
        objects: RefCell<HashMap<String, (Vec<u8>, String)>>,
        states: RefCell<HashMap<String, Vec<u8>>>,
        opened: RefCell<Vec<u64>>,
        chunk: Cell<usize>,
    }

    impl MemStore {
        pub(crate) fn with(key: &str, bytes: &[u8]) -> Self {
            let store = Self::default();
            store.chunk.set(1_000);
            store.put(key, bytes, "v1");
            store
        }

        fn put(&self, key: &str, bytes: &[u8], etag: &str) {
            self.objects
                .borrow_mut()
                .insert(key.to_string(), (bytes.to_vec(), etag.to_string()));
        }

        fn state(&self, key: &str) -> Option<Vec<u8>> {
            self.states.borrow().get(&state_key(key)).cloned()
        }
    }

    struct MemChunks {
        bytes: Vec<u8>,
        at: usize,
        chunk: usize,
    }

    #[async_trait::async_trait(?Send)]
    impl Chunks for MemChunks {
        async fn next(&mut self) -> Result<Option<Vec<u8>>, String> {
            let end = (self.at + self.chunk).min(self.bytes.len());
            let chunk = self.bytes[self.at..end].to_vec();
            self.at = end;
            Ok((!chunk.is_empty()).then_some(chunk))
        }
    }

    #[async_trait::async_trait(?Send)]
    impl BeefStore for MemStore {
        async fn stamp(&self, key: &str) -> Result<Option<Stamp>, String> {
            Ok(self.objects.borrow().get(key).map(|(bytes, etag)| Stamp {
                size: bytes.len() as u64,
                etag: etag.clone(),
            }))
        }

        async fn open(
            &self,
            key: &str,
            from: u64,
            stamp: &Stamp,
        ) -> Result<Box<dyn Chunks>, String> {
            let objects = self.objects.borrow();
            let (bytes, etag) = objects.get(key).ok_or("no object")?;
            if *etag != stamp.etag {
                return Err("the object changed".to_string());
            }
            self.opened.borrow_mut().push(from);
            Ok(Box::new(MemChunks {
                bytes: bytes[from as usize..].to_vec(),
                at: 0,
                chunk: self.chunk.get(),
            }))
        }

        async fn load(&self, key: &str) -> Result<Option<Vec<u8>>, String> {
            Ok(self.states.borrow().get(key).cloned())
        }

        async fn save(&self, key: &str, state: Vec<u8>) -> Result<(), String> {
            self.states.borrow_mut().insert(key.to_string(), state);
            Ok(())
        }

        async fn clear(&self, key: &str) -> Result<(), String> {
            self.states.borrow_mut().remove(key);
            Ok(())
        }
    }

    const KEY: &str = "02abc/upload.beef";

    fn word(answer: AtRest) -> PaymentVerdict {
        match answer {
            AtRest::Done(verdict) => verdict.word,
            other => panic!("no verdict: {other:?}"),
        }
    }

    /// One pass with a slice of no time (every pass pauses at the element it
    /// is on) and `lookups` lookups.
    async fn pass(store: &MemStore, headers: &Roots, lookups: usize) -> AtRest {
        let clock = || 0u64;
        verify_at_rest(
            store,
            KEY,
            &terms(),
            Some(headers),
            &Slices {
                time: Slice {
                    clock: &clock,
                    millis: 0,
                },
                lookups,
                inputs: u64::MAX,
                weight: u64::MAX,
                work_units: crate::beef_door::work_units_per_input(),
            },
        )
        .await
        .unwrap()
    }

    /// One pass with all the time and all the lookups it wants.
    async fn whole(store: &MemStore, headers: &Roots) -> AtRest {
        let clock = || 0u64;
        verify_at_rest(
            store,
            KEY,
            &terms(),
            Some(headers),
            &Slices {
                time: Slice {
                    clock: &clock,
                    millis: u64::MAX,
                },
                lookups: usize::MAX,
                inputs: u64::MAX,
                weight: u64::MAX,
                work_units: crate::beef_door::work_units_per_input(),
            },
        )
        .await
        .unwrap()
    }

    /// Passes until a verdict: the verdict and the passes that were pending.
    async fn passes(
        store: &MemStore,
        headers: &Roots,
        lookups: usize,
    ) -> (DoorVerdict, Vec<Pending>) {
        let mut pending = Vec::new();
        loop {
            match pass(store, headers, lookups).await {
                AtRest::Pending(p) => {
                    assert!(store.state(KEY).is_some(), "a pause saves its state");
                    pending.push(p);
                }
                AtRest::Done(verdict) => return (verdict, pending),
                AtRest::NotFound => panic!("the object is there"),
            }
            assert!(pending.len() < 10_000, "the passes end");
        }
    }

    /// bsv-rs 0.5.0 renamed the cursor's magic `BSC1` to `BSC2` and refuses
    /// the old one ("restart their reading"). A door state saved by the
    /// relay on 0.4.x is no state on 0.6.0: the next pass reads the object
    /// from its start and comes to the whole reading's verdict.
    #[tokio::test]
    async fn a_state_saved_under_bsv_rs_0_4_is_no_state_and_the_reading_starts_over() {
        let (bytes, root) = chain(50);
        let headers = Roots::of(&[(HEIGHT, root)]);
        let store = MemStore::with(KEY, &bytes);
        assert!(matches!(
            pass(&store, &headers, usize::MAX).await,
            AtRest::Pending(_)
        ));
        let saved = store.state(KEY).expect("a pause saves its state");
        assert!(Rest::from_binary(&saved).is_some());
        let at = saved
            .windows(4)
            .position(|w| w == b"BSC3")
            .expect("the cursor's magic");
        let mut old = saved.clone();
        old[at..at + 4].copy_from_slice(b"BSC1");
        assert_eq!(Rest::from_binary(&old), None);
        store.states.borrow_mut().insert(state_key(KEY), old);
        assert_eq!(
            whole(&store, &headers).await,
            AtRest::Done(inline(&bytes, &headers).await)
        );
        assert_eq!(store.state(KEY), None, "a verdict leaves no state");
    }

    /// bsv-rs 0.8.1 writes the cursor `BSC3` (the atomic walk's edges after
    /// the transactions) and reads 0.5.0 to 0.8.0's `BSC2` as `BSC3` with no
    /// edge, so a resumed walk reaches less: a valid chain paused after two
    /// links comes back `UnrelatedTransaction` (shown here on the reader).
    /// A door state saved by the relay on 0.7.0 holds a `BSC2` cursor, so it
    /// is no state on 0.7.1: the next pass reads the object from its start
    /// and comes to the whole reading's verdict, never that refusal.
    #[tokio::test]
    async fn a_state_saved_under_bsv_rs_0_7_is_no_state_and_the_reading_starts_over() {
        let (bytes, root) = chain(5);
        let headers = Roots::of(&[(HEIGHT, root)]);
        // The BUMP and three links, between two elements.
        let mut reader = StreamVerifier::new(bytes.as_slice(), AskedAfter, None);
        for _ in 0..1 + 3 {
            assert!(matches!(reader.step().unwrap(), Progress::Stepped));
        }
        let stored = reader.cursor().to_binary();
        let tail = 8 + 1 + 3 * (32 + 1 + 32) + 1;
        assert_eq!(stored[stored.len() - tail..][..8], 3u64.to_le_bytes());
        let mut bsc2 = b"BSC2".to_vec();
        bsc2.extend_from_slice(&stored[4..stored.len() - tail]);
        bsc2.push(0);
        let cursor = Cursor::from_binary(&bsc2).expect("0.8.1 reads BSC2");
        let rest = &bytes[cursor.offset() as usize..];
        assert!(matches!(
            bsv_rs::transaction::beef_stream::resume(cursor, rest, AskedAfter).unwrap(),
            Verdict::Invalid {
                kind: Kind::UnrelatedTransaction,
                ..
            }
        ));
        // The same cursor in a door state of the scripts' reading.
        let mut saved = STATE_MAGIC.to_vec();
        saved.push(Phase::Scripts.byte());
        saved.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        saved.extend_from_slice(&0u64.to_le_bytes());
        saved.extend_from_slice(&2u32.to_le_bytes());
        saved.extend_from_slice(b"v1");
        let mut current = saved.clone();
        current.extend_from_slice(&stored);
        assert!(
            Rest::from_binary(&current).is_some(),
            "the layout is the door's"
        );
        saved.extend_from_slice(&bsc2);
        assert_eq!(Rest::from_binary(&saved), None);
        let store = MemStore::with(KEY, &bytes);
        store.states.borrow_mut().insert(state_key(KEY), saved);
        let verdict = inline(&bytes, &headers).await;
        assert_eq!(verdict.word, PaymentVerdict::Verified { satoshis: FEE });
        assert_eq!(whole(&store, &headers).await, AtRest::Done(verdict));
        assert_eq!(store.state(KEY), None, "a verdict leaves no state");
    }

    /// The state's magic is `RMBD3` since 0.8.11. A door state saved by the
    /// relay from 0.4.4 to 0.8.10 carries `RMBD2` before the same layout, so
    /// it is no state on 0.8.11: the next pass reads the object from its
    /// start, saves its own state, and the reading comes to the whole
    /// reading's verdict.
    #[tokio::test]
    async fn a_state_saved_under_the_previous_magic_is_no_state_and_the_reading_starts_over() {
        let (bytes, root) = chain(30);
        let headers = Roots::of(&[(HEIGHT, root)]);
        let store = MemStore::with(KEY, &bytes);
        // Chunks smaller than an element, so every pass pauses an element on.
        store.chunk.set(40);
        // Pass by pass through the structure, and two elements into the
        // scripts' reading.
        let (mut phase, mut elements) = (Phase::Structure, 0);
        while (phase, elements) != (Phase::Scripts, 2) {
            let AtRest::Pending(paused) = pass(&store, &headers, usize::MAX).await else {
                panic!("a pause");
            };
            (phase, elements) = (paused.phase, paused.elements);
        }
        let saved = store.state(KEY).expect("a pause saves its state");
        assert!(saved.starts_with(b"RMBD3"), "the door's magic");
        let rest = Rest::from_binary(&saved).expect("the door's own state");
        assert_eq!(rest.phase, Phase::Scripts);
        // The same state under the previous magic: every byte after it is
        // the one the door saved.
        let mut old = saved.clone();
        old[..STATE_MAGIC.len()].copy_from_slice(b"RMBD2");
        assert_eq!(Rest::from_binary(&old), None);
        store.states.borrow_mut().insert(state_key(KEY), old);
        let opened = store.opened.borrow().len();
        let AtRest::Pending(first) = pass(&store, &headers, usize::MAX).await else {
            panic!("a pause");
        };
        assert_eq!(
            (first.phase, first.elements),
            (Phase::Structure, 1),
            "read from the start"
        );
        assert_eq!(store.opened.borrow()[opened], 0, "opened at its first byte");
        // The pause saved the door's own state over the old one.
        let saved = store.state(KEY).expect("a pause saves its state");
        assert!(saved.starts_with(STATE_MAGIC));
        let (verdict, _) = passes(&store, &headers, usize::MAX).await;
        assert_eq!(verdict, inline(&bytes, &headers).await);
        assert_eq!(verdict.word, PaymentVerdict::Verified { satoshis: FEE });
        assert_eq!(store.state(KEY), None, "a verdict leaves no state");
    }

    #[tokio::test]
    async fn an_object_at_rest_in_one_pass_is_the_inline_verdict() {
        let (bytes, root) = chain(50);
        let headers = Roots::of(&[(HEIGHT, root)]);
        let store = MemStore::with(KEY, &bytes);
        assert_eq!(
            whole(&store, &headers).await,
            AtRest::Done(inline(&bytes, &headers).await)
        );
        assert_eq!(store.state(KEY), None, "a verdict leaves no state");
        // The structure from the start, then the subject alone from where
        // it starts (one element, for the output), then the scripts from the
        // start (0.4.4: the output before a script runs).
        let subject = raw_tx(&[0; 32], FEE, PAID).len() as u64;
        assert_eq!(*store.opened.borrow(), [0, bytes.len() as u64 - subject, 0]);
    }

    #[tokio::test]
    async fn a_reading_resumed_at_every_element_comes_to_the_verdict_of_the_whole() {
        let links = 120;
        let (bytes, root) = chain(links);
        let headers = Roots::of(&[(HEIGHT, root)]);
        let store = MemStore::with(KEY, &bytes);
        // Chunks smaller than an element, so every pass fetches.
        store.chunk.set(40);
        let (verdict, pending) = passes(&store, &headers, usize::MAX).await;
        assert_eq!(verdict.word, PaymentVerdict::Verified { satoshis: FEE });
        // One BUMP and the links: a pause after each element, in the
        // structure and then in the scripts (0.4.4), and a last pass that
        // reads the stream's end and the verdict.
        for phase in [Phase::Structure, Phase::Scripts] {
            let read: Vec<&Pending> = pending.iter().filter(|p| p.phase == phase).collect();
            let elements: Vec<u64> = read.iter().map(|p| p.elements).collect();
            assert_eq!(elements, (1..=links as u64 + 1).collect::<Vec<_>>());
            assert!(read.windows(2).all(|w| w[0].offset < w[1].offset));
        }
        assert_eq!(pending.len(), 2 * (links + 1));
        assert!(pending.iter().all(|p| p.size == bytes.len() as u64));
        assert_eq!(
            headers.asked(),
            [HEIGHT],
            "the root is asked once, at the end"
        );
        assert_eq!(store.state(KEY), None);
        // Each pass read on from its cursor; the start is read twice, once
        // a reading (the structure, then the scripts).
        let opened = store.opened.borrow();
        assert_eq!(opened.iter().filter(|from| **from == 0).count(), 2);
        assert_eq!(opened[0], 0);
    }

    #[tokio::test]
    async fn invalid_bytes_at_depth_are_named_the_same_across_passes() {
        let (mut bytes, root) = chain(60);
        let headers = Roots::of(&[(HEIGHT, root)]);
        // The link at 40 names a previous txid no element carries. Before
        // it: the prefix and the version (40), the BUMP count and the BUMP
        // (1 + 41), the transaction count (1), link 0 behind its two format
        // bytes and links 1 to 39 behind one each; then its own format byte,
        // its version and its input count.
        let raw = raw_tx(&[0; 32], 1_000, SPENT).len();
        let prev_at = 40 + 42 + 1 + (2 + raw) + 39 * (1 + raw) + 1 + 5;
        bytes[prev_at] ^= 1;
        let one = MemStore::with(KEY, &bytes);
        let AtRest::Done(in_one) = whole(&one, &headers).await else {
            panic!("a verdict");
        };
        assert_eq!(
            in_one.named,
            Some(Named {
                offset: prev_at as u64,
                kind: "InputNamesNoElement".to_string()
            })
        );
        let many = MemStore::with(KEY, &bytes);
        many.chunk.set(40);
        let (in_many, pending) = passes(&many, &headers, usize::MAX).await;
        assert_eq!(in_many, in_one);
        assert_eq!(pending.len(), 41, "the BUMP and the 40 links before it");
        assert_eq!(many.state(KEY), None, "a refusal leaves no state");
        assert!(headers.asked().is_empty());
    }

    #[tokio::test]
    async fn a_state_of_another_upload_is_dropped_and_the_reading_starts_over() {
        let (bytes, root) = chain(30);
        let headers = Roots::of(&[(HEIGHT, root)]);
        let store = MemStore::with(KEY, &bytes);
        store.chunk.set(40);
        for _ in 0..10 {
            assert!(matches!(
                pass(&store, &headers, usize::MAX).await,
                AtRest::Pending(_)
            ));
        }
        // The uploader puts other bytes at the key: a chain whose subject
        // pays one satoshi less.
        let mut other = bytes.clone();
        let amount_at = bytes.len() - raw_tx(&[0; 32], FEE, PAID).len() + 4 + 1 + 36 + 1 + 4 + 1;
        assert_eq!(other[amount_at], FEE as u8);
        other[amount_at] -= 1;
        store.put(KEY, &other, "v2");
        let AtRest::Pending(first) = pass(&store, &headers, usize::MAX).await else {
            panic!("a pause");
        };
        assert_eq!(first.elements, 1, "read from the start");
        let (verdict, _) = passes(&store, &headers, usize::MAX).await;
        // The subject's txid is no longer the prefix's.
        assert_eq!(
            verdict.named,
            Some(Named {
                offset: 4,
                kind: "SubjectMissing".to_string()
            })
        );
        // A state that is not a state is no state.
        store.put(KEY, &bytes, "v3");
        store
            .states
            .borrow_mut()
            .insert(state_key(KEY), b"RMBD1 not a state".to_vec());
        assert_eq!(
            word(whole(&store, &headers).await),
            PaymentVerdict::Verified { satoshis: FEE }
        );
    }

    #[tokio::test]
    async fn the_roots_are_asked_in_slices_and_a_failed_lookup_is_come_back_to() {
        // Three proven parents at three heights, and a subject spending the
        // first: no Atomic prefix, so the others need no spender.
        let parents: Vec<Vec<u8>> = (1..=3u8).map(|i| raw_tx(&[i; 32], 1_000, SPENT)).collect();
        let ids: Vec<Hash32> = parents.iter().map(|p| txid(p)).collect();
        let heights = [850_003u32, 850_001, 850_002];
        let bumps: Vec<(u32, Hash32)> = heights.iter().copied().zip(ids.iter().copied()).collect();
        let mut txs: Vec<(Option<u8>, Vec<u8>)> = parents
            .iter()
            .enumerate()
            .map(|(i, p)| (Some(i as u8), p.clone()))
            .collect();
        txs.push((None, raw_tx(&ids[0], FEE, PAID)));
        let bytes = beef(&bumps, &txs, None);

        let headers = Roots::of(&bumps);
        let store = MemStore::with(KEY, &bytes);
        store.chunk.set(40);
        let (verdict, pending) = passes(&store, &headers, 1).await;
        assert_eq!(verdict.word, PaymentVerdict::Verified { satoshis: FEE });
        assert_eq!(
            headers.asked(),
            [850_001, 850_002, 850_003],
            "each once, lowest first"
        );
        let rooting: Vec<(u64, u64)> = pending
            .iter()
            .filter(|p| p.roots > 0)
            .map(|p| (p.roots_asked, p.roots))
            .collect();
        assert_eq!(rooting, [(1, 3), (2, 3)]);
        assert_eq!(store.state(KEY), None);

        // The header service cannot answer at the middle height: the word is
        // the lookup's, the state stays at that root, and the next request
        // asks from there on.
        let down = Roots::of(&[bumps[0], bumps[1]]);
        let store = MemStore::with(KEY, &bytes);
        let AtRest::Done(verdict) = whole(&store, &down).await else {
            panic!("a verdict");
        };
        assert_eq!(
            verdict.word,
            PaymentVerdict::Unverifiable(UnverifiableReason::HeaderLookupFailed {
                height: 850_002,
                reason: "no header at 850002".to_string()
            })
        );
        assert_eq!(down.asked(), [850_001, 850_002, 850_003]);
        assert_eq!(
            store.opened.borrow().len(),
            3,
            "the structure, the subject, the scripts"
        );
        assert_eq!(
            word(whole(&store, &headers).await),
            PaymentVerdict::Verified { satoshis: FEE }
        );
        assert_eq!(headers.asked()[3..], [850_002, 850_003]);
        // 0.8.12: and the Atomic prefix's subject, from the bundle's first
        // bytes, as no reading ended in this request to name it.
        assert_eq!(
            store.opened.borrow().len(),
            5,
            "the bytes are not read again, only the prefix and the subject"
        );
        assert_eq!(store.opened.borrow()[3], 0, "the prefix, from the start");
        assert_eq!(store.state(KEY), None);

        // A root the header does not carry is the word at once.
        let wrong = Roots::of(&[bumps[0], (850_001, [0; 32]), bumps[2]]);
        let store = MemStore::with(KEY, &bytes);
        assert_eq!(
            whole(&store, &wrong).await,
            AtRest::Done(
                PaymentVerdict::RootMismatch {
                    height: 850_001,
                    merkle_root: display_hex(&ids[1])
                }
                .into()
            )
        );
        assert_eq!(wrong.asked(), [850_001]);
    }

    #[tokio::test]
    async fn no_object_and_no_header_service() {
        let (bytes, root) = chain(3);
        let headers = Roots::of(&[(HEIGHT, root)]);
        let store = MemStore::default();
        assert_eq!(whole(&store, &headers).await, AtRest::NotFound);
        let store = MemStore::with(KEY, &bytes);
        let clock = || 0u64;
        let slices = Slices {
            time: Slice {
                clock: &clock,
                millis: 0,
            },
            lookups: 1,
            inputs: u64::MAX,
            weight: u64::MAX,
            work_units: crate::beef_door::work_units_per_input(),
        };
        assert_eq!(
            verify_at_rest(&store, KEY, &terms(), None, &slices)
                .await
                .unwrap(),
            AtRest::Done(PaymentVerdict::NoHeaderService.into())
        );
        assert!(store.opened.borrow().is_empty(), "nothing is read");
    }

    #[test]
    fn the_state_is_kept_where_no_upload_key_reaches() {
        let identity = "02".to_string() + &"ab".repeat(32);
        let key = crate::beef_upload::build_upload_key(&identity, "uuid");
        let state = state_key(&key);
        assert_eq!(state, format!("door-state/{identity}/uuid.beef"));
        assert!(!crate::beef_upload::key_is_owned_by(&identity, &state));
    }

    /// The slice by the clock: a reading pauses at the element in hand once
    /// the time is spent, and not before.
    #[tokio::test]
    async fn the_slice_is_time_read_when_a_chunk_is_fetched() {
        let (bytes, root) = chain(100);
        let headers = Roots::of(&[(HEIGHT, root)]);
        let store = MemStore::with(KEY, &bytes);
        store.chunk.set(40);
        let ticks = Cell::new(0u64);
        let clock = || {
            ticks.set(ticks.get() + 1);
            ticks.get()
        };
        let slices = Slices {
            time: Slice {
                clock: &clock,
                millis: 50,
            },
            lookups: usize::MAX,
            inputs: u64::MAX,
            weight: u64::MAX,
            work_units: crate::beef_door::work_units_per_input(),
        };
        let mut pauses = 0;
        loop {
            match verify_at_rest(&store, KEY, &terms(), Some(&headers), &slices)
                .await
                .unwrap()
            {
                AtRest::Pending(_) => pauses += 1,
                AtRest::Done(verdict) => {
                    assert_eq!(verdict.word, PaymentVerdict::Verified { satoshis: FEE });
                    break;
                }
                AtRest::NotFound => panic!("the object is there"),
            }
        }
        // About 6,200 bytes read twice (the structure, then the scripts) in
        // 40-byte chunks, 50 fetches a slice.
        assert!((4..=10).contains(&pauses), "{pauses} pauses");
    }

    /// bsv-rs 0.5.0 added `Verdict::Unverifiable` (a mining check with no
    /// tip); the door answers it with the middleware's server-side word,
    /// never a refusal of the payer's bytes, named at the offset and check.
    #[test]
    fn a_mining_check_with_no_tip_is_the_server_s_decline() {
        let refused = Verdict::Unverifiable {
            offset: 7,
            txid: [0xab; 32],
            input: Some(1),
            check: bsv_rs::transaction::beef_stream::MiningCheck::Finality,
        };
        let door = refusal_word(refused);
        match &door.word {
            PaymentVerdict::Unverifiable(reason) => {
                assert!(reason.is_server_side(), "{reason:?}");
                assert!(matches!(
                    reason,
                    UnverifiableReason::MiningContextUnavailable {
                        offset: 7,
                        input: Some(1),
                        ..
                    }
                ));
            }
            other => panic!("{other:?}"),
        }
        let named = door.named.expect("named");
        assert_eq!((named.offset, named.kind.as_str()), (7, "Finality"));
    }

    // ---- transactions of exactly 64 bytes at this door ----
    //
    // The door does not take a subject of exactly 64 bytes as proven by a
    // path: it hands no proof on with it (`proof_handed`). The bundles below
    // put a 64-byte transaction at each place a payment can hold one, and
    // hold the door's verdict to the library's own `verify_stream` over the
    // same bytes, at every point the door can pause and resume. The parent
    // and the 64-byte child are the library's published witness's (bsv-rs
    // 0.8.15 `tests/proof_sixty_four_byte_leaf_unproven_witness.rs`,
    // `PARENT_TX` and `child_spending`); the rest are this suite's builders, with its own
    // `raw_tx` above and the proven coinbase of `tests/fixtures/lone.bin`.
    // The bytes are written in the order the entries were pushed (`written`).
    mod sixty_four {
        use super::*;
        use bsv_rs::transaction::{
            verify_stream, Beef, BeefTx, MerklePath, MerklePathLeaf, MockChainTracker, Transaction,
        };
        use std::fmt::Write as _;
        use std::panic::{catch_unwind, AssertUnwindSafe};

        // ---- the builders ----

        // A proven parent of 61 bytes with an anyone-can-spend (OP_TRUE) output.
        const PARENT_TX: &str = concat!(
            "01000000",
            "01",
            "2222222222222222222222222222222222222222222222222222222222222222",
            "00000000",
            "00",
            "ffffffff",
            "01",
            "e803000000000000",
            "01",
            "51",
            "00000000",
        );

        fn hex_bytes(hex: &str) -> Vec<u8> {
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect()
        }

        fn tx_from_hex(hex: &str) -> Transaction {
            let bytes = hex_bytes(hex);
            let tx = Transaction::from_binary(&bytes).expect("a valid transaction parses");
            assert_eq!(
                tx.to_binary().len(),
                bytes.len(),
                "re-serializes to its length"
            );
            tx
        }

        fn leaf_txid(offset: u64, hash: &str) -> MerklePathLeaf {
            MerklePathLeaf::new_txid(offset, hash.to_string())
        }
        fn leaf_hash(offset: u64, hash: &str) -> MerklePathLeaf {
            MerklePathLeaf::new(offset, hash.to_string())
        }
        fn path(bh: u32, levels: Vec<Vec<MerklePathLeaf>>) -> MerklePath {
            MerklePath::new(bh, levels.clone())
                .unwrap_or_else(|_| MerklePath::new_unchecked(bh, levels).unwrap())
        }

        // A short single-level path that treats `leaf` at offset 0 as a level-0 txid,
        // siblinged by a hash `sib`. Returns the path and its root.
        fn proof_of(leaf: &str, bh: u32) -> (MerklePath, String) {
            let sib = "ab".repeat(32);
            let p = path(bh, vec![vec![leaf_txid(0, leaf), leaf_hash(1, &sib)]]);
            let root = p.compute_root(Some(leaf)).expect("root");
            (p, root)
        }

        // Build F spending parent P's output 0 with an empty unlocking script; F
        // serializes to exactly 64 bytes whatever P's txid is.
        fn child_spending(parent: &Transaction) -> Transaction {
            let mut wire = hex_bytes(&parent.id());
            wire.reverse();
            let prevout: String = wire.iter().map(|b| format!("{b:02x}")).collect();
            let f_hex = format!(
                "{}{}{}{}{}{}{}{}{}{}{}",
                "01000000",
                "01",
                prevout,
                "00000000",
                "00",
                "ffffffff",
                "01",
                "0000000000000000",
                "04",
                "51525354",
                "00000000",
            );
            let mut f = tx_from_hex(&f_hex);
            assert_eq!(f.to_binary().len(), 64, "the child is 64 bytes");
            f.inputs[0].source_transaction = Some(Box::new(parent.clone()));
            f
        }

        // A BEEF of a proven parent (bump 0) and its 64-byte child F, F naming
        // `f_bump_index` into a bumps array [parent_proof, f_proof], where
        // f_proof carries F. Returns (beef, tracker-over-both-roots, f_txid,
        // parent_txid).
        fn beef_parent_and_child(
            f_bump_index: Option<usize>,
        ) -> (Beef, MockChainTracker, String, String) {
            let mut parent = tx_from_hex(PARENT_TX);
            let (pp, proot) = proof_of(&parent.id(), 700_000);
            parent.merkle_path = Some(pp.clone());
            let f = child_spending(&parent);
            let f_txid = f.id();
            let parent_txid = parent.id();

            let (fp, froot) = proof_of(&f_txid, 800_000);

            let mut tracker = MockChainTracker::new(900_000);
            tracker.add_root(700_000, proot);
            tracker.add_root(800_000, froot);

            let mut beef = Beef::new();
            beef.bumps.push(pp);
            beef.bumps.push(fp);
            beef.txs.push(BeefTx::from_tx(parent, Some(0)));
            beef.txs.push(BeefTx::from_tx(f, f_bump_index));
            (beef, tracker, f_txid, parent_txid)
        }

        // As above, F naming its proof, at a chosen height.
        fn beef_sixty_four_named_root_at(
            f_height: u32,
        ) -> (Beef, String, (u32, String), (u32, String)) {
            let mut parent = tx_from_hex(PARENT_TX);
            let (pp, proot) = proof_of(&parent.id(), 700_000);
            parent.merkle_path = Some(pp.clone());
            let f = child_spending(&parent);
            let f_txid = f.id();
            let (fp, froot) = proof_of(&f.id(), f_height);
            let mut beef = Beef::new();
            beef.bumps.push(pp);
            beef.bumps.push(fp);
            beef.txs.push(BeefTx::from_tx(parent, Some(0)));
            beef.txs.push(BeefTx::from_tx(f, Some(1)));
            (beef, f_txid, (700_000, proot), (f_height, froot))
        }

        /// The library's own reading of a bundle, paused after each element,
        /// its cursor saved and read back and resumed: every point answers
        /// the whole reading's verdict.
        fn paused_resume_equals_whole(bytes: Vec<u8>, tracker: &MockChainTracker, label: &str) {
            let whole = verify_stream(&bytes[..], tracker, None).expect("a slice reads");
            let mut n = 0usize;
            let mut reader = StreamVerifier::new(&bytes[..], tracker, None);
            while let Progress::Stepped = reader.step().expect("steps") {
                n += 1;
            }
            for k in 0..=n {
                let mut reader = StreamVerifier::new(&bytes[..], tracker, None);
                let mut early: Option<Verdict> = None;
                for _ in 0..k {
                    if let Progress::Verdict(v) = reader.step().expect("steps") {
                        early = Some(v);
                        break;
                    }
                }
                if let Some(v) = early {
                    assert_eq!(v, whole, "{label}: the frame ended before k={k}");
                    continue;
                }
                let cursor = reader.cursor();
                let stored = cursor.to_binary();
                let restored = Cursor::from_binary(&stored).expect("the cursor reads back");
                assert_eq!(restored, cursor, "{label}: cursor round trip at k={k}");
                assert_eq!(
                    restored.to_binary(),
                    stored,
                    "{label}: byte round trip at k={k}"
                );
                let rest = &bytes[restored.offset() as usize..];
                let resumed = StreamVerifier::resume(restored, rest, tracker)
                    .run()
                    .expect("resume");
                assert_eq!(resumed, whole, "{label}: resumed verdict at k={k}");
            }
        }

        /// A 64-byte entry as an ancestor: the parent (proven) is spent by F
        /// (64 bytes, naming its own proof), which is spent by a 64-byte child.
        fn beef_sixty_four_ancestor() -> (Beef, MockChainTracker) {
            let mut parent = tx_from_hex(PARENT_TX);
            let (pp, proot) = proof_of(&parent.id(), 700_000);
            parent.merkle_path = Some(pp.clone());
            let f = child_spending(&parent);
            let (fp, froot) = proof_of(&f.id(), 800_000);
            let child = child_spending(&f);
            let mut tracker = MockChainTracker::new(900_000);
            tracker.add_root(700_000, proot);
            tracker.add_root(800_000, froot);
            let mut beef = Beef::new();
            beef.bumps.push(pp);
            beef.bumps.push(fp);
            beef.txs.push(BeefTx::from_tx(parent, Some(0)));
            beef.txs.push(BeefTx::from_tx(f, Some(1)));
            beef.txs.push(BeefTx::from_tx(child, None));
            (beef, tracker)
        }

        // ---- the shapes ----

        /// This suite's proven coinbase (`tests/lone_mined_subject.rs`): a
        /// BEEF V1 of one BUMP and one transaction; the transaction is the
        /// 60 bytes after the BUMP and the transaction count, before its
        /// BUMP flag and index.
        const LONE: &[u8] = include_bytes!("../tests/fixtures/lone.bin");
        fn lone_coinbase() -> Transaction {
            let cb = Transaction::from_binary(&LONE[47..LONE.len() - 2]).expect("a coinbase");
            assert_eq!(cb.to_binary().len(), 60);
            cb
        }

        /// The one output the 64-byte child carries: four bytes
        /// of script at no satoshis.
        const SIXTY_FOUR_SCRIPT: &[u8] = &[0x51, 0x52, 0x53, 0x54];

        fn wire(display: &str) -> Hash32 {
            let mut v = hex_bytes(display);
            v.reverse();
            v.try_into().expect("32 bytes")
        }

        struct Shape {
            name: &'static str,
            beef: Beef,
            /// The header answers, (height, root as the library's tracker
            /// takes it); the door's header service gives the same.
            answers: Vec<(u32, String)>,
            /// (label, script, satoshis, the subject's output can meet them)
            terms: Vec<(&'static str, &'static [u8], u64, bool)>,
            /// The tip's proof the door must hand on (c).
            expect_proof: Option<u64>,
        }

        const DOOR: (&str, &[u8], u64, bool) = ("door", PAID, FEE, true);
        const DOOR_UNMET: (&str, &[u8], u64, bool) = ("door", PAID, FEE, false);
        const EMPTY: &[u8] = &[];
        const OWN: (&str, &[u8], u64, bool) = ("own-output", SIXTY_FOUR_SCRIPT, 0, true);

        fn parent_root() -> (String, String) {
            let parent = tx_from_hex(PARENT_TX);
            let root = proof_of(&parent.id(), 700_000).1;
            (parent.id(), root)
        }

        /// The proven parent; a 64-byte entry spending it (this
        /// suite's `raw_tx`, with a four-byte output script a spend leaves
        /// clean: the 64-byte child's own output leaves four items
        /// on the stack, which the library's clean-stack rule refuses), named
        /// and carried by its own proof (`proof_of`); and a
        /// subject spending it that pays the door's terms (`raw_tx`).
        fn sixty_four_ancestor_under_a_payer(f_root_carried: bool) -> (Beef, Vec<(u32, String)>) {
            let mut parent = tx_from_hex(PARENT_TX);
            let (pp, p_root) = proof_of(&parent.id(), 700_000);
            parent.merkle_path = Some(pp.clone());
            let f_raw = raw_tx(&wire(&parent.id()), 1_000, &[0x51, 0x61, 0x61, 0x61]);
            assert_eq!(f_raw.len(), 64, "the entry is 64 bytes");
            let f = Transaction::from_binary(&f_raw).unwrap();
            let (fp, f_root) = proof_of(&f.id(), 800_000);
            let child = raw_tx(&txid(&f_raw), FEE, PAID);
            let mut beef = Beef::new();
            beef.bumps.push(pp);
            beef.bumps.push(fp);
            beef.txs.push(BeefTx::from_tx(parent, Some(0)));
            beef.txs.push(BeefTx::from_tx(f, Some(1)));
            beef.txs.push(BeefTx::from_tx(
                Transaction::from_binary(&child).unwrap(),
                None,
            ));
            let f_answer = if f_root_carried {
                f_root
            } else {
                "ee".repeat(32)
            };
            (beef, vec![(700_000, p_root), (800_000, f_answer)])
        }

        /// The parent and the 64-byte child, the child's proof replaced
        /// by one level-0 pair shared with `other`, which is pushed last and
        /// named to the same proof. `other_first` puts it at offset 0.
        fn shared_proof(other: Transaction, other_first: bool) -> (Beef, Vec<(u32, String)>) {
            let (mut beef, _t, f, _p) = beef_parent_and_child(Some(1));
            let o = other.id();
            let leaves = if other_first {
                vec![leaf_txid(0, &o), leaf_txid(1, &f)]
            } else {
                vec![leaf_txid(0, &f), leaf_txid(1, &o)]
            };
            let shared = path(800_000, vec![leaves]);
            let root = shared.compute_root(Some(&o)).expect("root");
            assert_eq!(shared.compute_root(Some(&f)).expect("root"), root);
            beef.bumps[1] = shared;
            beef.txs.push(BeefTx::from_tx(other, Some(1)));
            (beef, vec![(700_000, parent_root().1), (800_000, root)])
        }

        fn shapes() -> Vec<Shape> {
            let mut out = Vec::new();
            // (1) an entry of 64 bytes as SUBJECT, named and carried.
            let (beef, _t, f, _p) = beef_parent_and_child(Some(1));
            out.push(Shape {
                name: "1 subject-64 named+carried",
                beef,
                answers: vec![
                    (700_000, parent_root().1),
                    (800_000, proof_of(&f, 800_000).1),
                ],
                terms: vec![DOOR_UNMET, OWN],
                expect_proof: None,
            });
            // (2) an entry of 64 bytes as an ANCESTOR under a subject that
            // pays the door's terms.
            let (beef, answers) = sixty_four_ancestor_under_a_payer(true);
            out.push(Shape {
                name: "2 ancestor-64 under a payer",
                beef,
                answers,
                terms: vec![DOOR],
                expect_proof: None,
            });
            // (2w) a 64-byte ancestor under a subject that is itself 64 bytes.
            let (beef, _t) = beef_sixty_four_ancestor();
            let parent = tx_from_hex(PARENT_TX);
            let f = child_spending(&parent);
            out.push(Shape {
                name: "2w ancestor-64 under a subject-64",
                beef,
                answers: vec![
                    (700_000, parent_root().1),
                    (800_000, proof_of(&f.id(), 800_000).1),
                ],
                terms: vec![DOOR_UNMET, OWN],
                expect_proof: None,
            });
            // (3) one proof shared by an entry of 64 bytes and a proven
            // subject paying the door's terms.
            let x = Transaction::from_binary(&raw_tx(&[0x33; 32], FEE, PAID)).unwrap();
            let (beef, answers) = shared_proof(x, false);
            out.push(Shape {
                name: "3 shared proof, proven payer",
                beef,
                answers,
                terms: vec![DOOR],
                expect_proof: Some(1),
            });
            // (3c) the same with a mined coinbase as the subject (offset 0).
            let (beef, answers) = shared_proof(lone_coinbase(), true);
            out.push(Shape {
                name: "3c shared proof, mined coinbase",
                beef,
                answers,
                terms: vec![("lone", EMPTY, 1, true)],
                expect_proof: Some(1),
            });
            // (4) an entry of 64 bytes a proof carries that names no index.
            let (beef, _t, f, _p) = beef_parent_and_child(None);
            out.push(Shape {
                name: "4 subject-64 carried, no index",
                beef,
                answers: vec![
                    (700_000, parent_root().1),
                    (800_000, proof_of(&f, 800_000).1),
                ],
                terms: vec![DOOR_UNMET, OWN],
                expect_proof: None,
            });
            // (6) a proof only the 64-byte entry names, whose root the header
            // does not carry (it answers another), under a payer.
            let (beef, answers) = sixty_four_ancestor_under_a_payer(false);
            out.push(Shape {
                name: "6 its root not carried, payer",
                beef,
                answers,
                terms: vec![DOOR],
                expect_proof: None,
            });
            // (6w) the parent and the 64-byte child: the header has no answer
            // at the child's height.
            let (beef, _f, (ph, pr), _) = beef_sixty_four_named_root_at(800_000);
            out.push(Shape {
                name: "6w its root unanswered",
                beef,
                answers: vec![(ph, pr)],
                terms: vec![DOOR_UNMET, OWN],
                expect_proof: None,
            });
            out
        }

        /// The bundle's bytes in the order its entries were pushed (the
        /// library's `to_writer`; `to_binary` would sort them first).
        fn written(beef: &Beef) -> Vec<u8> {
            let mut w = bsv_rs::primitives::Writer::new();
            beef.to_writer(&mut w);
            w.into_bytes()
        }

        fn tracker_of(answers: &[(u32, String)]) -> MockChainTracker {
            let mut t = MockChainTracker::new(900_000);
            for (height, root) in answers {
                t.add_root(*height, root.clone());
            }
            t
        }

        fn headers_of(answers: &[(u32, String)]) -> Roots {
            Roots::of(
                &answers
                    .iter()
                    .map(|(h, r)| (*h, wire(r)))
                    .collect::<Vec<_>>(),
            )
        }

        fn short(s: String) -> String {
            s.chars().take(110).collect()
        }

        fn said(v: &DoorVerdict) -> String {
            short(format!("{:?}", v.word))
        }

        async fn door_pass(
            store: &MemStore,
            headers: &Roots,
            terms: &Terms<'_>,
            millis: u64,
            inputs: u64,
            lookups: usize,
        ) -> Result<AtRest, String> {
            let clock = || 0u64;
            verify_at_rest(
                store,
                KEY,
                terms,
                Some(headers),
                &Slices {
                    time: Slice {
                        clock: &clock,
                        millis,
                    },
                    lookups,
                    inputs,
                    weight: u64::MAX,
                    work_units: work_units_per_input(),
                },
            )
            .await
            .map_err(|e| format!("{e:?}"))
        }

        async fn done(answer: Result<AtRest, String>) -> Result<DoorVerdict, String> {
            match answer? {
                AtRest::Done(v) => Ok(v),
                other => Err(format!("no verdict: {other:?}")),
            }
        }

        /// The door's own pauses to its verdict: every state it saved, with
        /// the pending answer that named it.
        async fn walk(
            bytes: &[u8],
            headers: &Roots,
            terms: &Terms<'_>,
            millis: u64,
            inputs: u64,
        ) -> Result<(DoorVerdict, Vec<(Pending, Vec<u8>)>), String> {
            let store = MemStore::with(KEY, bytes);
            store.chunk.set(40);
            let mut states = Vec::new();
            loop {
                match door_pass(&store, headers, terms, millis, inputs, 1).await? {
                    AtRest::Pending(p) => {
                        let state = store.state(KEY).ok_or("a pause saved no state")?;
                        states.push((p, state));
                    }
                    AtRest::Done(v) => return Ok((v, states)),
                    AtRest::NotFound => return Err("not found".into()),
                }
                if states.len() > 10_000 {
                    return Err("the passes did not end".into());
                }
            }
        }

        /// One state read back through `Rest` and resumed to its end in one
        /// pass with all the time and lookups.
        async fn resumed(
            bytes: &[u8],
            headers: &Roots,
            terms: &Terms<'_>,
            state: &[u8],
        ) -> Result<DoorVerdict, String> {
            let rest = Rest::from_binary(state).ok_or("the state does not read back")?;
            if rest.to_binary() != state {
                return Err("the state's round trip differs".into());
            }
            let store = MemStore::with(KEY, bytes);
            store.chunk.set(40);
            store
                .states
                .borrow_mut()
                .insert(state_key(KEY), state.to_vec());
            done(door_pass(&store, headers, terms, u64::MAX, u64::MAX, usize::MAX).await).await
        }

        /// The door's steps short of the output's word: the structure, the
        /// scripts, the roots.
        async fn before_the_output(bytes: &[u8], headers: &Roots) -> Result<String, String> {
            let value = json!(bytes);
            let carrier = Carrier::of(&value).ok_or("no carrier")?;
            match read(None, Pass::Structure, &mut carrier.chunks(0), None).await? {
                Reading::Valid(..) => {}
                Reading::Refused(v) => {
                    return Ok(format!("REFUSED structure {}", short(format!("{v:?}"))))
                }
                Reading::Paused(_) => return Err("paused".into()),
            }
            let cursor = match read(None, Pass::Scripts, &mut carrier.chunks(0), None).await? {
                Reading::Valid(c, _) => c,
                Reading::Refused(v) => {
                    return Ok(format!("REFUSED scripts {}", short(format!("{v:?}"))))
                }
                Reading::Paused(_) => return Err("paused".into()),
            };
            match roots_word(&roots_of(&cursor), 0, None, headers, 0).await {
                Rooted::Word {
                    word: PaymentVerdict::Verified { .. },
                    ..
                } => Ok("ACCEPTED".into()),
                Rooted::Word { word, .. } => {
                    Ok(format!("REFUSED roots {}", short(format!("{word:?}"))))
                }
                Rooted::Paused(_) => Err("paused".into()),
            }
        }

        /// The tip at the end of a reading of `pass`: the proof the cursor
        /// lists, the subject's length, and the proof `paid_by` hands on (its
        /// line: none for a subject of 64 bytes).
        async fn tip_seen(
            bytes: &[u8],
            pass: Pass,
        ) -> Result<Option<(Option<u64>, usize, Option<u64>)>, String> {
            let value = json!(bytes);
            let carrier = Carrier::of(&value).ok_or("no carrier")?;
            match read(None, pass, &mut carrier.chunks(0), None).await? {
                Reading::Valid(cursor, _) => {
                    let tip = tip_of(&cursor)
                        .map_err(|e| format!("{e:?}"))?
                        .ok_or("no tip")?;
                    let raw = subject_raw(bytes[tip.at as usize..].to_vec(), &tip.txid)
                        .map_err(|e| format!("{e:?}"))?;
                    // The proof `paid_by` hands on, by its own line.
                    let handed = proof_handed(&tip, &raw);
                    Ok(Some((tip.proof, raw.len(), handed)))
                }
                _ => Ok(None),
            }
        }

        #[tokio::test]
        async fn every_sixty_four_byte_shape_at_every_pause_point_is_the_librarys_verdict() {
            let mut table = String::new();
            let mut faults: Vec<String> = Vec::new();
            for shape in shapes() {
                let bytes = written(&shape.beef);
                let tracker = tracker_of(&shape.answers);
                let library = verify_stream(&bytes[..], &tracker, None);
                let lib_valid = matches!(library, Ok(Verdict::Valid { .. }));
                let lib_said = match &library {
                    Ok(Verdict::Valid { .. }) => "Valid".to_string(),
                    other => short(format!("{other:?}")),
                };
                let lib_bytes = bytes.clone();
                let lib_pauses = match catch_unwind(AssertUnwindSafe(|| {
                    paused_resume_equals_whole(lib_bytes, &tracker, shape.name)
                })) {
                    Ok(()) => "ok".to_string(),
                    Err(e) => {
                        let msg = e
                            .downcast_ref::<String>()
                            .cloned()
                            .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                            .unwrap_or_default();
                        faults.push(format!(
                            "{}: the library's own paused != whole: {msg}",
                            shape.name
                        ));
                        short(format!("PANIC {msg}"))
                    }
                };
                // (c) the tip, at the end of each pass.
                let tip_s = tip_seen(&bytes, Pass::Structure).await;
                let tip_c = tip_seen(&bytes, Pass::Scripts).await;
                if matches!((&tip_s, &tip_c), (Ok(Some(_)), Ok(Some(_)))) && tip_s != tip_c {
                    faults.push(format!(
                        "{}: the tip differs between the passes: {tip_s:?} / {tip_c:?}",
                        shape.name
                    ));
                }
                let tip_said = match &tip_s {
                    Ok(Some((listed, len, handed))) => {
                        if *handed != shape.expect_proof {
                            faults.push(format!(
                                "{}: tip handed {handed:?}, expected {:?}",
                                shape.name, shape.expect_proof
                            ));
                        }
                        format!("listed {listed:?}, len {len}, handed {handed:?}")
                    }
                    Ok(None) => "no tip (refused)".to_string(),
                    Err(e) => {
                        faults.push(format!("{}: tip error {e}", shape.name));
                        format!("ERR {e}")
                    }
                };
                let headers = headers_of(&shape.answers);
                let pre = before_the_output(&bytes, &headers).await;
                for (label, script, satoshis, meets) in &shape.terms {
                    let terms = Terms {
                        output_index: 0,
                        expected_script: script,
                        required_satoshis: *satoshis,
                    };
                    let value = json!(bytes);
                    let inline =
                        verify_inline(&Carrier::of(&value).unwrap(), &terms, Some(&headers))
                            .await
                            .map_err(|e| format!("{e:?}"));
                    let store = MemStore::with(KEY, &bytes);
                    store.chunk.set(40);
                    let one = done(
                        door_pass(&store, &headers, &terms, u64::MAX, u64::MAX, usize::MAX).await,
                    )
                    .await;
                    let one_said = match &one {
                        Ok(v) => said(v),
                        Err(e) => format!("ERR {e}"),
                    };
                    // (a) inline == one pass at rest.
                    if inline != one {
                        faults.push(format!(
                            "{} [{label}]: inline {inline:?} != at rest {one:?}",
                            shape.name
                        ));
                    }
                    // (a) every pause point: a slice of no time (a pause at
                    // every element of the structure and the scripts, and one
                    // lookup a pass at the roots), and one input a pass
                    // (pauses between a transaction's inputs).
                    let mut walked = [[0usize; 4]; 2]; // per walk: structure, scripts, roots, inside a transaction
                    let mut resumed_bad = 0usize;
                    for (w, (millis, inputs)) in
                        [(0u64, u64::MAX), (u64::MAX, 1u64)].into_iter().enumerate()
                    {
                        match walk(&bytes, &headers, &terms, millis, inputs).await {
                            Ok((walked_to, states)) => {
                                if Ok(&walked_to) != one.as_ref() {
                                    faults.push(format!("{} [{label}]: the walk's verdict {} != one pass {one_said}", shape.name, said(&walked_to)));
                                }
                                for (pending, state) in &states {
                                    match pending.phase {
                                        Phase::Structure => walked[w][0] += 1,
                                        Phase::Scripts => walked[w][1] += 1,
                                        Phase::Roots => walked[w][2] += 1,
                                    }
                                    if pending.input.is_some() {
                                        walked[w][3] += 1;
                                    }
                                    let again = resumed(&bytes, &headers, &terms, state).await;
                                    if again != one {
                                        resumed_bad += 1;
                                        faults.push(format!(
                                            "{} [{label}]: RESUMED at {:?} el {} input {:?} said {again:?}, one pass {one_said}",
                                            shape.name, pending.phase, pending.elements, pending.input
                                        ));
                                    }
                                }
                            }
                            Err(e) => {
                                faults.push(format!("{} [{label}]: walk error {e}", shape.name))
                            }
                        }
                    }
                    // (b) the door's verdict held to the library's.
                    let door_ok =
                        matches!(&one, Ok(v) if matches!(v.word, PaymentVerdict::Verified { .. }));
                    let (compared, equal) = if *meets {
                        ("verdict", door_ok == lib_valid)
                    } else {
                        let pre_ok = matches!(&pre, Ok(s) if s == "ACCEPTED");
                        ("before the output", pre_ok == lib_valid)
                    };
                    if !equal {
                        faults.push(format!("{} [{label}]: DIFFERS ({compared}): library {lib_said}, door {one_said}, before the output {pre:?}", shape.name));
                    }
                    let _ = writeln!(
                        table,
                        "{} | terms {label}{} | library {lib_said} | door {one_said} | before-output {} | {} ({compared}) | tip {tip_said} | pauses walked (no-time slice) structure {} scripts {} roots {}; (one-input slice) structure {} scripts {} roots {} inside-tx {} | resumed!=one {resumed_bad} | inline==one {} | library paused==whole {lib_pauses}",
                        shape.name,
                        if *meets { "" } else { " (unmet by a subject of 64 bytes)" },
                        match &pre { Ok(s) => s.clone(), Err(e) => format!("ERR {e}") },
                        if equal { "EQUAL" } else { "DIFFERS" },
                        walked[0][0], walked[0][1], walked[0][2], walked[1][0], walked[1][1], walked[1][2], walked[1][3] + walked[0][3],
                        inline == one,
                    );
                }
            }
            println!("{table}");
            assert!(faults.is_empty(), "{}", faults.join("\n"));
        }

        /// The parent and the 64-byte child, the child naming a proof that
        /// does not carry it: its proof is replaced by one over another
        /// leaf (`proof_of`), whose root the header answers.
        fn sixty_four_naming_a_proof_not_carrying_it() -> (Beef, Vec<(u32, String)>) {
            let (mut beef, _t, _f, _p) = beef_parent_and_child(Some(1));
            let (other, root) = proof_of(&"cd".repeat(32), 800_000);
            beef.bumps[1] = other;
            (beef, vec![(700_000, parent_root().1), (800_000, root)])
        }

        /// A bundle in which an entry of exactly 64 bytes names a proof that
        /// does not carry it. The door's verdict for such a bundle is the
        /// library's own (`verify_stream` over the same bytes and header
        /// answers, in its words, `refusal_word`): inline, at rest in one
        /// pass, and resumed from every state the door saves, under a slice
        /// of no time and under a slice of one input, at the door's terms
        /// and at terms the entry's own output meets. No reading of it ends
        /// valid, so the door hands no proof on with it.
        #[tokio::test]
        async fn a_64_byte_entry_naming_a_proof_that_does_not_carry_it_is_the_librarys_verdict_at_every_pause_point(
        ) {
            const NAME: &str = "a 64-byte entry naming a proof that does not carry it";
            let (beef, answers) = sixty_four_naming_a_proof_not_carrying_it();
            let bytes = written(&beef);
            let tracker = tracker_of(&answers);
            let headers = headers_of(&answers);
            let library = verify_stream(&bytes[..], &tracker, None).expect("a slice reads");
            assert!(
                !matches!(library, Verdict::Valid { .. }),
                "{NAME}: the library's verdict is a refusal: {library:?}"
            );
            paused_resume_equals_whole(bytes.clone(), &tracker, NAME);
            let expected = refusal_word(library.clone());
            assert_eq!(tip_seen(&bytes, Pass::Structure).await, Ok(None));
            assert_eq!(tip_seen(&bytes, Pass::Scripts).await, Ok(None));
            let mut points = Vec::new();
            for (label, script, satoshis, _) in [DOOR, OWN] {
                let terms = Terms {
                    output_index: 0,
                    expected_script: script,
                    required_satoshis: satoshis,
                };
                let value = json!(bytes);
                let inline = verify_inline(&Carrier::of(&value).unwrap(), &terms, Some(&headers))
                    .await
                    .expect("inline reads");
                let store = MemStore::with(KEY, &bytes);
                store.chunk.set(40);
                let one =
                    done(door_pass(&store, &headers, &terms, u64::MAX, u64::MAX, usize::MAX).await)
                        .await
                        .expect("one pass");
                assert_eq!(one, expected, "{NAME} [{label}]: one pass is the library's");
                assert_eq!(inline, one, "{NAME} [{label}]: inline is one pass");
                for (millis, inputs) in [(0u64, u64::MAX), (u64::MAX, 1u64)] {
                    let (walked_to, states) = walk(&bytes, &headers, &terms, millis, inputs)
                        .await
                        .expect("the walk ends");
                    assert_eq!(walked_to, one, "{NAME} [{label}]: the walk's verdict");
                    for (pending, state) in &states {
                        let again = resumed(&bytes, &headers, &terms, state)
                            .await
                            .expect("the state resumes");
                        assert_eq!(
                            again, one,
                            "{NAME} [{label}]: resumed at {:?} el {} input {:?}",
                            pending.phase, pending.elements, pending.input
                        );
                        points.push(format!(
                            "{label} slice({millis},{inputs}) {:?} el {} input {:?}",
                            pending.phase, pending.elements, pending.input
                        ));
                    }
                }
            }
            println!(
                "{NAME}: library {library:?}; door {:?}; {} pause points resumed to it: {points:?}",
                expected.word,
                points.len()
            );
            assert!(!points.is_empty(), "{NAME}: the door paused at least once");
        }
    }
}
