//! The payment door's reader (0.4.0, the no-limits program): a payment's BEEF
//! read as a stream, one element in hand, never refused for its counts. The
//! route holds a payment's bytes to `payments::payment_budget_bytes()` before
//! the reader is reached (`payments::check_payment_size` inline,
//! `verify_at_rest_within` at rest); the reader itself names no size.
//!
//! The reader is bsv-rs's `StreamVerifier`: one step per element, and under a
//! budget a stop between two elements or between two inputs of a transaction
//! (`step_until`, `Timed::Paused`). What it holds is the element in hand and its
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
//! per-input budget and the work spent. Every reading is given the budget.
//! What that costs is said plainly: beside the index the reader keeps each
//! transaction's outputs until an input of the BEEF spends them, so an
//! output nothing in the BEEF spends is held to the end of the reading.
//!
//! The six words are bsv-middleware-rs 0.4.1's. Its `verify_payment` reads
//! the whole payment in one pass (`verify_stream` behind a tee,
//! `src/payment_core.rs:350-364`), with no slice for one request. The door
//! reads the structure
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
//! (`BeefStore`, the R2 bucket in the Worker).
//!
//! A bundle's verdict is one whole read's (0.8.13). A reading is of the whole
//! bundle, from its first byte, by one reader: no reader is started from
//! another's place, and no reader's place is kept. The first request for an
//! object at rest reads for one slice (of time, and of inputs run); a reading
//! that stops short is dropped, the door saves beside the object only that it
//! stopped, and answers `Pending`; the next request reads the bundle again
//! from its first byte, with no slice. Only the header lookups are spread over
//! more requests (`ROOT_LOOKUPS_PER_PASS`), each after a whole read of its own.
//! The count of the roots carried is kept with the SHA-256 of the bytes it was
//! counted over and of those roots (`Rest`), and serves them and no others: a
//! bundle is `Verified` with every one of its own roots asked.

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
use bsv_rs::transaction::beef_stream::{display_hex, Hash32, SpendRefusal, Step, TxBody};
use bsv_rs::transaction::{
    BeefDecoder, Element, Headers, Progress, StreamVerifier, Timed, Verdict,
};
use serde_json::Value;

/// The bytes the door decodes from an inline payment at a time.
const CHUNK: usize = 64 * 1024;

/// The time the first request for an object at rest reads before it stops: a
/// slice of the work, not a bound on it (the next request reads the whole). A Worker's request has 30 s of CPU
/// by default; the clock here is wall time read at each chunk of the object
/// (it only moves at I/O), which is never less than the CPU spent.
pub const VERIFY_SLICE_MILLIS: u64 = 15_000;

/// The header lookups one request makes for an object at rest before it saves
/// its place: each is a subrequest, and a request has a bounded number of
/// those. A slice, not a bound.
pub const ROOT_LOOKUPS_PER_PASS: usize = 500;

/// The inputs whose scripts the first request for an object at rest runs
/// before it stops (0.4.4, bsv-rs 0.4.4's clock between inputs): the slice
/// counted in work, beside the slice in time. A Worker's clock moves only at
/// I/O, and between two inputs of a transaction in hand there is none, so the
/// time slice alone never pauses inside a transaction there; this does. A
/// slice, not a bound. At 0.4.4 a P2PKH input under a FORKID digest costs
/// about 51 us native release (`tests/hostile_wide_door.rs`,
/// `the_widest_element_at_0_4_4`), so 20,000 of them about 1.1 s.
pub const SCRIPT_INPUTS_PER_PASS: u64 = 20_000;

/// The weight the first request's inputs may carry before it stops: each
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
/// accepted. Like the work budget, it is set on every reader the door builds.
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
/// next chunk and steps the same reader again (`BeefStream::next_element`
/// keeps its decoder across a failed read, bsv-rs 0.4.3
/// `beef_stream.rs:1570-1599`, and `StreamVerifier::step` latches no verdict on
/// one, `:2721-2748`).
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
/// read before the reading stops.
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

/// How far a reading has come, for the pending answer. It is told to the
/// client and to nothing else: no reading starts from it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Reached {
    /// The elements read.
    elements: u64,
    /// The input reached inside the transaction after them, when the reading
    /// stopped between two inputs: the first whose script has not run.
    input: Option<u32>,
    /// The bytes those elements take, from the bundle's first.
    offset: u64,
}

/// What a whole read of a valid bundle gives.
#[derive(Debug)]
struct Whole {
    reached: Reached,
    /// The SHA-256 of the bytes read, the bundle's first to its last.
    bundle: Hash32,
    /// The subject the library's verdict names (the Atomic prefix's), if any.
    subject: Option<Hash32>,
    /// The roots its BUMPs claim, each once, lowest height first.
    roots: Vec<(u64, Hash32)>,
    /// The transaction written last.
    tip: Option<Tip>,
    /// The first transaction of the node's confiscation form with no proof.
    confiscation: Option<Hash32>,
}

/// What one reading came to.
#[derive(Debug)]
enum Reading {
    /// The structure is valid and every unproven spend is one its script
    /// allows.
    Valid(Whole),
    /// Invalid bytes, or a spend the interpreter refused.
    Refused(Verdict),
    /// The slice is spent, and the reading is over with no verdict: the next
    /// one starts at the bundle's first byte.
    Paused(Reached),
}

/// The elements of the bytes the reader is given, beside it: bsv-rs's verifier
/// hands out no element it stepped, and the door needs the place of the
/// transaction written last, the BUMP that proves it, and where each element
/// ends. The library's own decoder over the same chunks; it judges nothing.
#[derive(Default)]
struct Outline {
    decoder: BeefDecoder,
    /// The decoder refused the bytes: the reader refuses them too.
    refused: bool,
    /// Where each element the reader has yet to step ends.
    ends: VecDeque<u64>,
    bumps: u64,
    /// Each level-0 txid, and the earliest BUMP that carries it.
    proven: HashMap<Hash32, u64>,
    /// The last raw transaction: its txid and the offset of its leading byte.
    last: Option<(Hash32, u64)>,
    /// The first transaction of the node's confiscation form with no proof.
    confiscation: Option<Hash32>,
}

impl Outline {
    /// The elements that end in `chunk`, the next of the bundle's bytes.
    fn follow(&mut self, chunk: &[u8]) {
        let mut input = chunk;
        while !self.refused {
            let element = match self.decoder.next(&mut input) {
                Ok(Step::Element(element)) => element,
                Ok(Step::NeedMore | Step::Done) => return,
                Err(_) => {
                    self.refused = true;
                    return;
                }
            };
            self.ends.push_back(self.decoder.offset());
            match element {
                Element::Bump(bump) => {
                    for txid in bump.proven() {
                        self.proven.entry(*txid).or_insert(self.bumps);
                    }
                    self.bumps += 1;
                }
                Element::Tx {
                    offset,
                    txid,
                    bump_index,
                    body,
                } => {
                    self.last = Some((txid, offset));
                    if unproven_confiscation(bump_index, &body) {
                        self.confiscation.get_or_insert(txid);
                    }
                }
                Element::TxidOnly { .. } => {}
            }
        }
    }

    /// The transaction written last, once the reader has stepped every
    /// element. An outline that did not come to the same end as the reader is
    /// an error, never an answer.
    fn tip(&self) -> Result<Option<Tip>, String> {
        if self.refused || !self.ends.is_empty() {
            return Err("the bundle's outline is not the one verified".to_string());
        }
        Ok(self.last.map(|(txid, at)| Tip {
            txid,
            at,
            proof: self.proven.get(&txid).copied(),
        }))
    }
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
    clock: &'a dyn Fn() -> u64,
    millis: u64,
    started: u64,
    /// The inputs one request runs before it stops (`Slices::inputs`).
    inputs: u64,
    ran: Cell<u64>,
    /// The weight they may carry (`Slices::weight`).
    weight: u64,
    weighed: Cell<u64>,
    work_units: u64,
}

impl<'a> Since<'a> {
    /// The request's slices; or, when a reading of the object has stopped
    /// before, none of them: this one reads the whole. The work each input
    /// may cost is the same for both.
    fn now(slices: &'a Slices<'a>, stopped_before: bool) -> Self {
        let slice = |of: u64| if stopped_before { u64::MAX } else { of };
        Self {
            clock: slices.time.clock,
            millis: slice(slices.time.millis),
            started: (slices.time.clock)(),
            inputs: slice(slices.inputs),
            ran: Cell::new(0),
            weight: slice(slices.weight),
            weighed: Cell::new(0),
            work_units: slices.work_units,
        }
    }

    fn spent(&self) -> bool {
        self.ran.get() >= self.inputs
            || self.weighed.get() >= self.weight
            || (self.clock)().saturating_sub(self.started) >= self.millis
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

/// Reads a bundle from its first byte (`chunks` stands there) to a verdict, or
/// until the slice is spent. The slice is looked at when a chunk is fetched,
/// and the element in hand is then finished; and (0.4.4, bsv-rs 0.4.4) between
/// two inputs of a transaction whose scripts run. A reading that stops is
/// over: its reader goes with it.
async fn read(
    pass: Pass,
    chunks: &mut dyn Chunks,
    slice: Option<&Since<'_>>,
) -> Result<Reading, String> {
    let feed = Feed::default();
    let mut verifier = match pass {
        Pass::Structure => StreamVerifier::structure_only(feed.clone(), AskedAfter, None),
        Pass::Scripts => StreamVerifier::new(feed.clone(), AskedAfter, None),
    };
    // The work and memory budgets are local configuration, set on every
    // reader.
    verifier.set_work_limit(Some(
        slice.map_or_else(work_units_per_input, |since| since.work_units),
    ));
    verifier.set_memory_limit(Some(STACK_MEMORY_BYTES));
    let mut outline = Outline::default();
    let mut bundle = Sha256::new();
    let mut reached = Reached::default();
    // Where the element in hand began, in the bytes handed over: an input
    // weighs what was fetched since.
    let element_from = Cell::new(0u64);
    // The inputs of the element in hand whose scripts have run: the verifier
    // asks once before each input but the first.
    let inputs_run = Cell::new(0u32);
    let mut between_inputs = || {
        inputs_run.set(inputs_run.get().saturating_add(1));
        let bytes = feed.taken() - element_from.get();
        slice.is_some_and(|since| since.spent_another(bytes))
    };
    let mut pause = false;
    loop {
        match verifier.step_until(&mut between_inputs) {
            Ok(Timed::Paused) => {
                reached.input = Some(inputs_run.get());
                return Ok(Reading::Paused(reached));
            }
            Ok(Timed::Progress(Progress::Stepped)) => {
                element_from.set(feed.taken());
                inputs_run.set(0);
                reached.elements += 1;
                reached.offset = outline.ends.pop_front().unwrap_or(reached.offset);
                if pass == Pass::Scripts {
                    SCRIPTED.with(|n| n.set(n.get() + 1));
                }
                if pause {
                    return Ok(Reading::Paused(reached));
                }
            }
            Ok(Timed::Progress(Progress::Verdict(Verdict::Valid { subject, mut roots }))) => {
                roots.sort_unstable();
                roots.dedup();
                return Ok(Reading::Valid(Whole {
                    reached,
                    bundle: bundle.finalize(),
                    subject,
                    roots,
                    tip: outline.tip()?,
                    confiscation: outline.confiscation,
                }));
            }
            Ok(Timed::Progress(Progress::Verdict(refused))) => {
                return Ok(Reading::Refused(refused))
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                pause |= slice.is_some_and(Since::spent);
                match chunks.next().await? {
                    Some(chunk) => {
                        outline.follow(&chunk);
                        bundle.update(&chunk);
                        feed.push(chunk);
                    }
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

/// The front of the node's confiscation form: a transaction whose first output's
/// script starts with these bytes, whatever that output's value.
const CONFISCATION_FORM: [u8; 7] = [0x00, 0x6a, 0x04, b'c', b'f', b't', b'x'];

/// Whether a transaction with no proof is of the node's confiscation form.
///
/// A transaction whose first output is of the node's confiscation form is valid
/// only when a node holds it on its list. This door holds no such list and
/// refuses a payment whose bundle carries one.
fn unproven_confiscation(bump_index: Option<u64>, body: &TxBody) -> bool {
    bump_index.is_none()
        && body
            .outputs
            .first()
            .is_some_and(|first| body.raw[first.script.clone()].starts_with(&CONFISCATION_FORM))
}

/// The refusal of a payment whose bundle carries `txid`, a transaction of the
/// node's confiscation form with no proof.
fn confiscation_word(txid: &Hash32) -> PaymentVerdict {
    malformed(format!(
        "the first output of transaction {} is of the node's confiscation form, valid only when a node holds it on its list, and this door holds no such list",
        display_hex(txid)
    ))
}

/// The subject of a reading: the transaction written last, the offset of its
/// leading byte, and, when it is mined, the place in the BEEF of the earliest
/// BUMP that proves it (0.5.6, W19). The door holds the bytes it then fetches
/// to this txid (`subject_raw`) and the BUMP it fetches to its place
/// (`bump_bytes`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Tip {
    txid: Hash32,
    at: u64,
    proof: Option<u64>,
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
/// names another transaction (the subject the reading names) is the door's own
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
///
/// Before the output, a bundle that carries a transaction of the node's
/// confiscation form with no proof is refused (`confiscation_word`).
async fn paid_by<'o>(
    whole: &Whole,
    terms: &Terms<'_>,
    open: impl AsyncFn(u64) -> Result<Box<dyn Chunks + 'o>, DoorError>,
) -> Result<Result<(Hash32, u64), PaymentVerdict>, DoorError> {
    if let Some(txid) = &whole.confiscation {
        return Ok(Err(confiscation_word(txid)));
    }
    let Some(tip) = &whole.tip else {
        return Ok(Err(PaymentVerdict::Unverifiable(
            UnverifiableReason::NoTransaction,
        )));
    };
    if let Some(subject) = whole.subject {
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
    let proof = match proof_handed(tip, &raw) {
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
    let whole = match read(Pass::Structure, &mut carrier.chunks(0), None)
        .await
        .map_err(DoorError::Source)?
    {
        Reading::Valid(whole) => whole,
        Reading::Refused(refused) => return Ok(Err(refusal_word(refused))),
        Reading::Paused(_) => {
            return Err(DoorError::Internal(
                "a reading with no slice paused".to_string(),
            ))
        }
    };
    Ok(paid_by(
        &whole,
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
    match read(Pass::Structure, &mut carrier.chunks(0), None)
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
/// request and not at rest, so there is no slice to stop at. The order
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
    let whole = match read(Pass::Scripts, &mut carrier.chunks(0), None)
        .await
        .map_err(DoorError::Source)?
    {
        Reading::Valid(whole) => whole,
        Reading::Refused(refused) => return Ok(refusal_word(refused)),
        Reading::Paused(_) => {
            return Err(DoorError::Internal(
                "a reading with no slice paused".to_string(),
            ))
        }
    };
    match roots_word(&whole.roots, 0, None, headers, satoshis).await {
        Rooted::Word { word, .. } => Ok(judged(word, txid)),
        Rooted::Paused(_) => Err(DoorError::Internal(
            "the roots with no slice paused".to_string(),
        )),
    }
}

/// Where an inline payment is spooled before its scripts run (0.4.4,
/// bsv-low #591 H1): `<sender's identity key>/inline-<sha256 of the BEEF>.beef`.
/// The same request sent again names the same key, so it finds the bytes and
/// the door's state beside them; the key is the sender's prefix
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

/// The state's magic: `RMBD5` since 0.8.13. A state saved under another magic
/// is no state, and its object is read as one no request has read.
const STATE_MAGIC: &[u8; 5] = b"RMBD5";

/// Where a reading at rest is (0.4.4, bsv-low #591 H1): the structure, then
/// (for a payment whose output pays) the scripts, then the roots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Structure,
    Scripts,
    Roots,
}

impl Phase {
    /// The word a pending answer names it by.
    pub fn name(self) -> &'static str {
        match self {
            Phase::Structure => "structure",
            Phase::Scripts => "scripts",
            Phase::Roots => "roots",
        }
    }
}

/// The door's state for one object at rest: that a reading of it stopped, or
/// ended with roots still to ask. A count of roots carried is kept with what it
/// was counted over, the bundle's bytes and the roots themselves, and serves
/// nothing else, whatever the store says of the object. Nothing of the reading
/// is in it: no verdict, no byte of the bundle and no place to read from. The
/// default is the state of a reading that stopped: no root is carried.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Rest {
    /// The SHA-256 of the whole bytes the roots were read from.
    bundle: Hash32,
    /// The SHA-256 of the roots the count covers (`roots_digest`).
    roots: Hash32,
    /// The roots asked and carried, in `Whole::roots`'s order.
    roots_asked: u64,
}

/// The SHA-256 of an ordered list of roots: each its height, then its hash.
fn roots_digest(roots: &[(u64, Hash32)]) -> Hash32 {
    let mut sha = Sha256::new();
    for (height, root) in roots {
        sha.update(&height.to_le_bytes()).update(root);
    }
    sha.finalize()
}

impl Rest {
    /// The state of a bundle whose first `carried` roots are carried.
    fn carried(whole: &Whole, carried: usize) -> Self {
        Self {
            bundle: whole.bundle,
            roots: roots_digest(&whole.roots[..carried]),
            roots_asked: carried as u64,
        }
    }

    /// The place of the first root of `whole` still to ask: past the count's
    /// roots when `whole` is the very bytes and roots it was counted over, and
    /// the first root otherwise. A count that leaves no root to ask is no
    /// count.
    fn first_to_ask(&self, whole: &Whole) -> usize {
        usize::try_from(self.roots_asked)
            .ok()
            .filter(|asked| *asked < whole.roots.len() && *self == Self::carried(whole, *asked))
            .unwrap_or(0)
    }

    /// The magic, the bundle's hash, the roots' hash, the count.
    fn to_binary(&self) -> Vec<u8> {
        let mut out = STATE_MAGIC.to_vec();
        out.extend_from_slice(&self.bundle);
        out.extend_from_slice(&self.roots);
        out.extend_from_slice(&self.roots_asked.to_le_bytes());
        out
    }

    /// The state from its bytes; anything else is no state.
    fn from_binary(bin: &[u8]) -> Option<Self> {
        let rest = bin.strip_prefix(STATE_MAGIC)?;
        let (bundle, rest) = rest.split_first_chunk::<32>()?;
        let (roots, rest) = rest.split_first_chunk::<32>()?;
        Some(Self {
            bundle: *bundle,
            roots: *roots,
            roots_asked: u64::from_le_bytes(rest.try_into().ok()?),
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
    /// reads the object whole, or asks the roots still to ask.
    Pending(Pending),
    /// There is no object at the key.
    NotFound,
}

/// One request's slices for an object at rest.
pub struct Slices<'a> {
    pub time: Slice<'a>,
    pub lookups: usize,
    /// The inputs whose scripts the first request runs before it stops
    /// (`SCRIPT_INPUTS_PER_PASS`), asked between two inputs as the clock is.
    pub inputs: u64,
    /// The weight those inputs may carry, each the bytes of its transaction
    /// (`SCRIPT_WEIGHT_PER_PASS`).
    pub weight: u64,
    /// LOCAL work per input, set on every reader.
    pub work_units: u64,
}

/// The object at `key` through the door, for one request: read from its first
/// byte as a stream, never held whole. The first request reads for its slices;
/// one that stops short says so beside the object, and a request that finds
/// that reads the whole from the first byte with no slice. A saved count of
/// roots carried serves the bytes it was counted over and no others (`Rest`);
/// for any other bytes at the key every root is asked. `lookups` is the slice
/// every request keeps.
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
    let state_key = state_key(key);
    let saved = store
        .load(&state_key)
        .await
        .map_err(source)?
        .and_then(|bin| Rest::from_binary(&bin));
    let since = Since::now(slices, saved.is_some());
    let open = async |at: u64| -> Result<Box<dyn Chunks>, DoorError> {
        store.open(key, at, &stamp).await.map_err(source)
    };
    // Every reading opens the object at its first byte.
    let reading = async |pass: Pass| -> Result<Reading, DoorError> {
        let mut chunks = open(0).await?;
        read(pass, chunks.as_mut(), Some(&since))
            .await
            .map_err(source)
    };
    let pause = async |phase: Phase, reached: Reached, rest: Rest, roots: usize| {
        store
            .save(&state_key, rest.to_binary())
            .await
            .map_err(source)?;
        Ok(AtRest::Pending(Pending {
            phase,
            elements: reached.elements,
            input: reached.input,
            offset: reached.offset,
            size: stamp.size,
            roots_asked: rest.roots_asked,
            roots: roots as u64,
        }))
    };
    let done = async |verdict: DoorVerdict| {
        store.clear(&state_key).await.map_err(source)?;
        Ok(AtRest::Done(verdict))
    };
    let whole = match reading(Pass::Structure).await? {
        Reading::Valid(whole) => whole,
        Reading::Refused(refused) => return done(refusal_word(refused)).await,
        Reading::Paused(reached) => {
            return pause(Phase::Structure, reached, Rest::default(), 0).await
        }
    };
    let judged_bytes = whole.bundle;
    // The output, before a script runs: the subject alone is read again, one
    // element; a mined subject's BUMP, one BUMP in hand.
    let paid = paid_by(&whole, terms, &open).await;
    // The door's own refusal ends the reading as a verdict does: its state
    // goes, and the same bytes again are read afresh.
    if let Err(DoorError::SubjectNotLast { .. }) = &paid {
        store.clear(&state_key).await.map_err(source)?;
    }
    let (txid, satoshis) = match paid? {
        Ok(paid) => paid,
        Err(word) => return done(word.into()).await,
    };
    let whole = match reading(Pass::Scripts).await? {
        Reading::Valid(whole) => whole,
        Reading::Refused(refused) => return done(refusal_word(refused)).await,
        Reading::Paused(reached) => {
            return pause(Phase::Scripts, reached, Rest::default(), 0).await
        }
    };
    // One verdict is of one bundle: the scripts and the roots are of the bytes
    // whose output was judged.
    if whole.bundle != judged_bytes {
        return Err(DoorError::Source(
            "the object changed while it was read".to_string(),
        ));
    }
    let roots = whole.roots.len();
    let from = saved.map_or(0, |rest| rest.first_to_ask(&whole));
    match roots_word(&whole.roots, from, Some(slices.lookups), headers, satoshis).await {
        Rooted::Paused(place) => {
            pause(
                Phase::Roots,
                whole.reached,
                Rest::carried(&whole, place),
                roots,
            )
            .await
        }
        Rooted::Word {
            word,
            failed_at: Some(place),
        } => {
            // A header service that could not answer keeps the roots already
            // carried: the retry asks from this one on.
            pause(
                Phase::Roots,
                whole.reached,
                Rest::carried(&whole, place),
                roots,
            )
            .await?;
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
    use std::collections::BTreeSet;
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
        let Reading::Valid(whole) = read(Pass::Scripts, &mut carrier.chunks(0), None)
            .await
            .unwrap()
        else {
            panic!("a valid chain");
        };
        let Tip {
            txid: subject,
            at,
            proof,
        } = whole.tip.expect("a tip");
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

    /// The tip is the last raw transaction written, at its leading byte, with
    /// the earliest BUMP that carries it when it is proven; in both passes.
    #[tokio::test]
    async fn the_tip_is_the_transaction_written_last_and_the_earliest_bump_that_proves_it() {
        async fn tip(bytes: &[u8], pass: Pass) -> Option<Tip> {
            let tx = json!(bytes);
            let carrier = Carrier::of(&tx).unwrap();
            match read(pass, &mut carrier.chunks(0), None).await.unwrap() {
                Reading::Valid(whole) => whole.tip,
                other => panic!("a valid bundle: {other:?}"),
            }
        }
        let last = raw_tx(&[0; 32], FEE, PAID).len();
        for pass in [Pass::Structure, Pass::Scripts] {
            for links in 1..=5 {
                let (bytes, _) = chain(links);
                let at = bytes.len() - last;
                assert_eq!(
                    tip(&bytes, pass).await,
                    Some(Tip {
                        txid: txid(&bytes[at..]),
                        at: at as u64,
                        proof: (links == 1).then_some(0),
                    }),
                    "{links} links, {pass:?}"
                );
            }
            // Carried by the second BUMP and by the third, which it names.
            let raw = raw_tx(&[0x11; 32], FEE, PAID);
            let id = txid(&raw);
            let bumps = [(HEIGHT, [7; 32]), (HEIGHT + 1, id), (HEIGHT + 2, id)];
            let mut bytes = beef(&bumps, &[(Some(2), raw)], None);
            let expected = Some(Tip {
                txid: id,
                at: (bytes.len() - last) as u64,
                proof: Some(1),
            });
            assert_eq!(tip(&bytes, pass).await, expected, "{pass:?}");
            // A txid-only entry after it is no raw transaction.
            let count_at = bytes.len() - last - 3;
            assert_eq!(bytes[count_at], 1);
            bytes[count_at] = 2;
            bytes.push(2);
            bytes.extend_from_slice(&id);
            assert_eq!(tip(&bytes, pass).await, expected, "{pass:?}");
            assert_eq!(tip(&beef(&[], &[], None), pass).await, None, "{pass:?}");
        }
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
        /// Bytes that take the object's place, under its etag, before the
        /// opening of this number.
        then: RefCell<Option<(usize, Vec<u8>)>>,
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
            let opened = self.opened.borrow().len();
            if let Some((_, bytes)) = self.then.borrow_mut().take_if(|(at, _)| *at == opened) {
                self.put(key, &bytes, &stamp.etag);
            }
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

    /// The state is a hash, a hash and a count, and reads back as it was
    /// written; any other length is no state.
    #[test]
    fn the_state_reads_back_and_is_two_hashes_and_a_count() {
        let rest = Rest {
            bundle: [0xaa; 32],
            roots: [0xbb; 32],
            roots_asked: 500,
        };
        let mut saved = rest.to_binary();
        assert_eq!(saved.len(), 5 + 32 + 32 + 8);
        for cut in 0..saved.len() {
            assert_eq!(Rest::from_binary(&saved[..cut]), None, "cut at {cut}");
        }
        assert_eq!(Rest::from_binary(&saved), Some(rest));
        saved.push(0);
        assert_eq!(Rest::from_binary(&saved), None, "a byte more");
    }

    /// A state under any other magic is no state: the next request reads the
    /// object as one no request has read, for its slices and from its first
    /// byte, and what it saves is the door's own state. A state under the
    /// door's magic and past the bundle's roots asks every root.
    #[tokio::test]
    async fn a_state_under_another_magic_is_no_state() {
        let (bytes, root) = chain(30);
        let headers = Roots::of(&[(HEIGHT, root)]);
        let whole_read = inline(&bytes, &headers).await;
        assert_eq!(whole_read.word, PaymentVerdict::Verified { satoshis: FEE });
        for magic in [b"RMBD1", b"RMBD2", b"RMBD3", b"RMBD4"] {
            // The door's own layout behind another magic.
            let mut old = Rest::default().to_binary();
            old[..5].copy_from_slice(magic);
            assert_eq!(Rest::from_binary(&old), None);
            let store = MemStore::with(KEY, &bytes);
            store.chunk.set(40);
            store.states.borrow_mut().insert(state_key(KEY), old);
            let AtRest::Pending(first) = pass(&store, &headers, usize::MAX).await else {
                panic!("a stop at the first request's slice");
            };
            assert_eq!((first.phase, first.elements), (Phase::Structure, 1));
            assert_eq!(*store.opened.borrow(), [0], "from its first byte");
            let saved = store.state(KEY).expect("a stop saves the door's state");
            assert_eq!(saved, Rest::default().to_binary());
            assert!(saved.starts_with(b"RMBD5"));
            assert_eq!(
                pass(&store, &headers, usize::MAX).await,
                AtRest::Done(whole_read.clone())
            );
            assert_eq!(store.state(KEY), None, "a verdict leaves no state");
        }
        let store = MemStore::with(KEY, &bytes);
        let past = Rest {
            bundle: bsv_rs::primitives::sha256(&bytes),
            roots: roots_digest(&[(u64::from(HEIGHT), root)]),
            roots_asked: 1,
        };
        store
            .states
            .borrow_mut()
            .insert(state_key(KEY), past.to_binary());
        let asked = headers.asked().len();
        assert_eq!(whole(&store, &headers).await, AtRest::Done(whole_read));
        assert_eq!(headers.asked()[asked..], [HEIGHT], "its one root is asked");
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

    /// A reading that stops short is over. The next request, under the same
    /// slice, opens the object at its first byte and reads it whole.
    #[tokio::test]
    async fn a_reading_that_stops_short_starts_again_from_the_first_byte() {
        let links = 120;
        let (bytes, root) = chain(links);
        let headers = Roots::of(&[(HEIGHT, root)]);
        let store = MemStore::with(KEY, &bytes);
        store.chunk.set(40);
        let (verdict, pending) = passes(&store, &headers, usize::MAX).await;
        assert_eq!(verdict, inline(&bytes, &headers).await);
        assert_eq!(verdict.word, PaymentVerdict::Verified { satoshis: FEE });
        // The prefix and the version (40), the BUMP count, the BUMP (41).
        let stopped = Pending {
            phase: Phase::Structure,
            elements: 1,
            input: None,
            offset: 40 + 1 + 41,
            size: bytes.len() as u64,
            roots_asked: 0,
            roots: 0,
        };
        assert_eq!(pending, [stopped]);
        // The reading that stopped; then the structure, the subject alone for
        // its output, and the scripts.
        let subject = (bytes.len() - raw_tx(&[0; 32], FEE, PAID).len()) as u64;
        assert_eq!(*store.opened.borrow(), [0, 0, subject, 0]);
        assert_eq!(store.state(KEY), None);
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
        assert_eq!(pending.len(), 1, "one reading stops; the next is whole");
        assert_eq!(many.state(KEY), None, "a refusal leaves no state");
        assert!(headers.asked().is_empty());
    }

    #[tokio::test]
    async fn an_object_replaced_after_a_stop_is_read_from_its_first_byte() {
        let (bytes, root) = chain(30);
        let headers = Roots::of(&[(HEIGHT, root)]);
        let store = MemStore::with(KEY, &bytes);
        store.chunk.set(40);
        assert!(matches!(
            pass(&store, &headers, usize::MAX).await,
            AtRest::Pending(_)
        ));
        // The uploader puts other bytes at the key: a chain whose subject
        // pays one satoshi less.
        let mut other = bytes.clone();
        let amount_at = bytes.len() - raw_tx(&[0; 32], FEE, PAID).len() + 4 + 1 + 36 + 1 + 4 + 1;
        assert_eq!(other[amount_at], FEE as u8);
        other[amount_at] -= 1;
        store.put(KEY, &other, "v2");
        let opened = store.opened.borrow().len();
        let AtRest::Done(verdict) = pass(&store, &headers, usize::MAX).await else {
            panic!("a request that finds a stop reads the whole");
        };
        assert_eq!(store.opened.borrow()[opened..], [0], "from its first byte");
        assert_eq!(store.state(KEY), None);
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
        // The retry reads the bytes whole again, and asks from that root on.
        let opened = store.opened.borrow().clone();
        assert_eq!(opened.len(), 6);
        assert_eq!(opened[..3], opened[3..]);
        assert_eq!((opened[3], opened[5]), (0, 0));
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

    // ---- every point a reading can stop at ----

    /// What the door came to: its verdict, or its own refusal.
    type Answer = Result<DoorVerdict, DoorError>;

    /// A point a request stopped at: the reading, the elements read, the
    /// input reached, the roots asked.
    type Stop = (&'static str, u64, Option<u32>, u64);

    /// `bytes` at rest, the same request sent until it is answered: a slice of
    /// `millis` looks at the clock, of `inputs` inputs and of `lookups`
    /// lookups. The answer and every stop before it. Each request opens the
    /// object at its first byte.
    async fn requests(
        bytes: &[u8],
        headers: &Roots,
        terms: &Terms<'_>,
        slices: (u64, u64, usize),
        work_units: u64,
    ) -> (Answer, Vec<Pending>) {
        requests_over(&[bytes], headers, terms, slices, work_units).await
    }

    /// `requests` over objects that take each other's place at the key, all
    /// under one etag: each request finds the next, and the last stays.
    async fn requests_over(
        objects: &[&[u8]],
        headers: &Roots,
        terms: &Terms<'_>,
        (millis, inputs, lookups): (u64, u64, usize),
        work_units: u64,
    ) -> (Answer, Vec<Pending>) {
        let store = MemStore::with(KEY, objects[0]);
        // Smaller than any element, so a reading can stop after each.
        store.chunk.set(16);
        let ticks = Cell::new(0u64);
        let clock = || {
            ticks.set(ticks.get() + 1);
            ticks.get()
        };
        let slices = Slices {
            time: Slice {
                clock: &clock,
                millis,
            },
            lookups,
            inputs,
            weight: u64::MAX,
            work_units,
        };
        let mut stops = Vec::new();
        loop {
            if let Some(bytes) = objects.get(stops.len()) {
                store.put(KEY, bytes, "v1");
            }
            let opened = store.opened.borrow().len();
            let answer = verify_at_rest(&store, KEY, terms, Some(headers), &slices).await;
            assert_eq!(store.opened.borrow()[opened], 0, "from its first byte");
            match answer {
                Ok(AtRest::Pending(stop)) => stops.push(stop),
                Ok(AtRest::Done(verdict)) => return (Ok(verdict), stops),
                Ok(AtRest::NotFound) => panic!("the object is there"),
                Err(refused) => return (Err(refused), stops),
            }
            assert!(stops.len() < 100, "the requests end: {stops:?}");
        }
    }

    /// The answer of one whole read of `bytes`, inline and at rest, and every
    /// point a request can stop at, by the clock, between two inputs and at
    /// the roots: stopped at each, the door comes to that same answer, and no
    /// second reading of the object stops.
    async fn at_every_stop(
        name: &str,
        bytes: &[u8],
        headers: &Roots,
        terms: &Terms<'_>,
        work_units: u64,
    ) -> (Answer, BTreeSet<Stop>) {
        let no_slice = (u64::MAX, u64::MAX, usize::MAX);
        let (whole, stops) = requests(bytes, headers, terms, no_slice, work_units).await;
        assert!(stops.is_empty(), "{name}: no slice, no stop: {stops:?}");
        // The inline door's work budget is the build's.
        if work_units == work_units_per_input() {
            let tx = json!(bytes);
            let carrier = Carrier::of(&tx).unwrap();
            let inline = verify_inline(&carrier, terms, Some(headers)).await;
            assert_eq!(inline, whole, "{name}: inline");
        }
        let mut points = BTreeSet::new();
        for by_inputs in [false, true] {
            for n in 1.. {
                let slices = if by_inputs {
                    (u64::MAX, n, usize::MAX)
                } else {
                    (n, u64::MAX, 1)
                };
                let (answer, stops) = requests(bytes, headers, terms, slices, work_units).await;
                assert_eq!(answer, whole, "{name}: stopped at {stops:?}");
                let readings = stops.iter().filter(|p| p.phase != Phase::Roots).count();
                assert!(readings <= 1, "{name}: {stops:?}");
                points.extend(
                    stops
                        .iter()
                        .map(|p| (p.phase.name(), p.elements, p.input, p.roots_asked)),
                );
                // The slice outlasts the reading: no later point is left.
                if readings == 0 {
                    break;
                }
            }
        }
        (whole, points)
    }

    /// An unlocking script of no bytes: what an `OP_TRUE` output asks.
    const NONE: &[u8] = &[];

    /// A transaction of these inputs (txid, output, unlocking script,
    /// sequence) and outputs.
    fn tx_of(
        inputs: &[(Hash32, u32, &[u8], u32)],
        outputs: &[(u64, &[u8])],
        lock_time: u32,
    ) -> Vec<u8> {
        let mut t = 1u32.to_le_bytes().to_vec();
        varint(inputs.len() as u64, &mut t);
        for (prev, vout, unlock, sequence) in inputs {
            t.extend_from_slice(prev);
            t.extend_from_slice(&vout.to_le_bytes());
            varint(unlock.len() as u64, &mut t);
            t.extend_from_slice(unlock);
            t.extend_from_slice(&sequence.to_le_bytes());
        }
        varint(outputs.len() as u64, &mut t);
        for (satoshis, script) in outputs {
            t.extend_from_slice(&satoshis.to_le_bytes());
            varint(script.len() as u64, &mut t);
            t.extend_from_slice(script);
        }
        t.extend_from_slice(&lock_time.to_le_bytes());
        t
    }

    /// An entry of a BEEF V2: its format byte, the BUMP it names, its bytes.
    fn entry(bump: Option<u8>, raw: &[u8]) -> Vec<u8> {
        let mut e = bump.map_or(vec![0], |place| vec![1, place]);
        e.extend_from_slice(raw);
        e
    }

    /// A bundle, what one whole read of it says, and how many points a
    /// request for it can stop at.
    struct Bundle {
        bytes: Vec<u8>,
        headers: Roots,
        terms: Terms<'static>,
        work_units: u64,
        /// What the answer's `Debug` text names.
        says: String,
        stops: usize,
    }

    impl Bundle {
        fn of(says: &str, bytes: Vec<u8>, bumps: &[(u32, Hash32)], stops: usize) -> Self {
            Self {
                bytes,
                headers: Roots::of(bumps),
                terms: terms(),
                work_units: work_units_per_input(),
                says: says.to_string(),
                stops,
            }
        }
    }

    /// The elements of `late` before its own entries: the BUMP, a proven
    /// transaction, four links and the fork.
    const BEFORE: usize = 7;

    /// A bundle whose late entries are `own`'s: a BUMP (and `more`), a proven
    /// transaction, four links, a fork with an output any spender may take and
    /// one locked by `lock`, then the entries `own` makes of the fork's txid,
    /// then the payment, which spends the fork's first output.
    fn late(
        more: &[(u32, Hash32)],
        lock: &[u8],
        own: impl Fn(&Hash32) -> Vec<Vec<u8>>,
    ) -> (Vec<u8>, Vec<(u32, Hash32)>) {
        let oldest = raw_tx(&[0x11; 32], 1_000, SPENT);
        let mut bumps = vec![(HEIGHT, txid(&oldest))];
        bumps.extend_from_slice(more);
        let mut prev = txid(&oldest);
        let mut entries = vec![entry(Some(0), &oldest)];
        for _ in 0..4 {
            let link = raw_tx(&prev, 1_000, SPENT);
            prev = txid(&link);
            entries.push(entry(None, &link));
        }
        let fork = tx_of(
            &[(prev, 0, NONE, u32::MAX)],
            &[(500, SPENT), (500, lock)],
            0,
        );
        entries.push(entry(None, &fork));
        entries.extend(own(&txid(&fork)));
        entries.push(entry(None, &raw_tx(&txid(&fork), FEE, PAID)));
        let mut bytes = beef(&bumps, &[], None);
        assert_eq!(bytes.pop(), Some(0), "the count of no transaction");
        varint(entries.len() as u64, &mut bytes);
        bytes.extend(entries.concat());
        (bytes, bumps)
    }

    /// `bytes` behind the Atomic prefix naming `subject`.
    fn atomic(subject: &Hash32, bytes: &[u8]) -> Vec<u8> {
        let mut b = 0x0101_0101u32.to_le_bytes().to_vec();
        b.extend_from_slice(subject);
        b.extend_from_slice(bytes);
        b
    }

    /// The bundles: valid ones, one for each kind of invalid bytes a reading
    /// of the door's can name, one for each spend it refuses or declines (it
    /// gives the reader no tip, so the two refusals judged against one,
    /// `NonFinal` and `PrematureCoinbase`, are the declines `Finality` and
    /// `CoinbaseMaturity`), and one for each word on the output and the roots.
    fn bundles() -> Vec<Bundle> {
        let mut all = Vec::new();
        let max = u32::MAX;

        // Valid: a chain; a mined payment; three roots; a payment of six
        // inputs (its scripts stop between two of them, never at its end).
        let verified = "Verified { satoshis: 100 }";
        let (chain_bytes, oldest) = chain(12);
        let chain_bumps = [(HEIGHT, oldest)];
        all.push(Bundle::of(
            verified,
            chain_bytes.clone(),
            &chain_bumps,
            2 * 13,
        ));
        let (bytes, mined) = chain(1);
        all.push(Bundle::of(verified, bytes, &[(HEIGHT, mined)], 2 * 2));
        let parents: Vec<Vec<u8>> = (1..=3u8).map(|i| raw_tx(&[i; 32], 1_000, SPENT)).collect();
        let bumps: Vec<(u32, Hash32)> = (HEIGHT..).zip(parents.iter().map(|p| txid(p))).collect();
        let mut txs: Vec<(Option<u8>, Vec<u8>)> = (0..).map(Some).zip(parents).collect();
        txs.push((None, raw_tx(&bumps[0].1, FEE, PAID)));
        let bytes = beef(&bumps, &txs, None);
        all.push(Bundle::of(verified, bytes, &bumps, 2 * 7 + 2));
        let parent = tx_of(&[([0x11; 32], 0, NONE, max)], &[(50, SPENT); 6], 0);
        let id = txid(&parent);
        let inputs: Vec<(Hash32, u32, &[u8], u32)> =
            (0..6).map(|vout| (id, vout, NONE, max)).collect();
        let subject = tx_of(&inputs, &[(FEE, PAID)], 0);
        let bytes = beef(&[(HEIGHT, id)], &[(Some(0), parent), (None, subject)], None);
        all.push(Bundle::of(verified, bytes, &[(HEIGHT, id)], 3 + 2 + 5));

        // A late entry between the fork and the payment: sound, then each
        // that is invalid bytes.
        let spend = |fork: &Hash32| tx_of(&[(*fork, 1, NONE, max)], &[(500, SPENT)], 0);
        let (sound, sound_bumps) = late(&[], SPENT, |f| vec![entry(None, &spend(f))]);
        let elements = BEFORE + 2;
        all.push(Bundle::of(
            verified,
            sound.clone(),
            &sound_bumps,
            2 * elements,
        ));
        let kind = |kind: Kind| format!("kind: {kind:?}");
        type Own<'a> = &'a dyn Fn(&Hash32) -> Vec<u8>;
        let null = [0u8; 32];
        let invalid: [(Kind, Own<'_>); 11] = [
            (Kind::BadFlag, &|_| vec![7]),
            (Kind::BumpIndexNamesNoBump, &|f| entry(Some(9), &spend(f))),
            (Kind::TxidNotInBump, &|f| entry(Some(0), &spend(f))),
            (Kind::InputNamesNoElement, &|_| {
                entry(None, &spend(&[0x77; 32]))
            }),
            (Kind::StubNotProven, &|_| {
                [vec![2u8], vec![0x66; 32]].concat()
            }),
            (Kind::NoInputs, &|_| {
                entry(None, &tx_of(&[], &[(1, SPENT)], 0))
            }),
            (Kind::NoOutputs, &|f| {
                entry(None, &tx_of(&[(*f, 1, NONE, max)], &[], 0))
            }),
            (Kind::UnprovenCoinbase, &|_| {
                entry(
                    None,
                    &tx_of(&[(null, max, &[0x51; 4][..], max)], &[(1, SPENT)], 0),
                )
            }),
            (Kind::NullOutpoint, &|f| {
                let inputs: [(Hash32, u32, &[u8], u32); 2] =
                    [(*f, 1, NONE, max), (null, max, NONE, max)];
                entry(None, &tx_of(&inputs, &[(1, SPENT)], 0))
            }),
            (Kind::DuplicateInput, &|f| {
                entry(None, &tx_of(&[(*f, 1, NONE, max); 2], &[(1, SPENT)], 0))
            }),
            (Kind::ValueOutOfRange, &|f| {
                let over = 2_100_000_000_000_001;
                entry(None, &tx_of(&[(*f, 1, NONE, max)], &[(over, SPENT)], 0))
            }),
        ];
        for (named, own) in invalid {
            let (bytes, bumps) = late(&[], SPENT, |f| vec![own(f)]);
            all.push(Bundle::of(&kind(named), bytes, &bumps, BEFORE));
        }
        // An input count of one written in three bytes.
        let (bytes, bumps) = late(&[], SPENT, |_| vec![vec![0, 1, 0, 0, 0, 0xfd, 1, 0]]);
        all.push(Bundle::of(&kind(Kind::BadVarint), bytes, &bumps, BEFORE));

        // The frame: its first word, its end, its prefix.
        let raw = raw_tx(&[9; 32], FEE, PAID);
        all.push(Bundle::of(&kind(Kind::BadVersion), raw, &[], 0));
        let cut = sound[..sound.len() - 1].to_vec();
        all.push(Bundle::of(
            &kind(Kind::Truncated),
            cut,
            &sound_bumps,
            elements - 1,
        ));
        let longer = [&sound[..], &[0]].concat();
        all.push(Bundle::of(
            &kind(Kind::TrailingBytes),
            longer,
            &sound_bumps,
            elements,
        ));
        let paid = txid(&sound[sound.len() - raw_tx(&null, FEE, PAID).len()..]);
        for (named, subject) in [
            (Kind::SubjectMissing, [9; 32]),
            (Kind::UnrelatedTransaction, paid),
        ] {
            let bytes = atomic(&subject, &sound);
            all.push(Bundle::of(&kind(named), bytes, &sound_bumps, elements));
        }

        // The last BUMP of six: its height's varint, then its levels.
        let leaf = |offset: u8, id: u8| [&[offset, 2][..], &[id; 32]].concat();
        let low = [&[0xfeu8][..], &(HEIGHT + 5).to_le_bytes()].concat();
        let beyond = [&[0xffu8][..], &(1u64 << 32).to_le_bytes()].concat();
        for (says, height, levels, stops) in [
            (kind(Kind::TreeHeightOver64), &low, vec![65], 5),
            (kind(Kind::TreeHeightZero), &low, vec![0], 5),
            (
                kind(Kind::OffsetOutsideTree),
                &low,
                [vec![1, 1], leaf(2, 0xaa)].concat(),
                5,
            ),
            (kind(Kind::NoTxidAtLevelZero), &low, vec![1, 1, 0, 1], 5),
            (
                kind(Kind::MissingSibling),
                &low,
                [vec![1, 1], leaf(1, 0xaa)].concat(),
                5,
            ),
            (
                kind(Kind::MismatchedNode),
                &low,
                [vec![1, 3], leaf(0, 0xaa), leaf(1, 0xbb), leaf(0, 0xcc)].concat(),
                5,
            ),
            // Sound bytes at a height no header can carry.
            (
                "claims the block height 4294967296".to_string(),
                &beyond,
                [vec![1, 1], leaf(0, 0xaa)].concat(),
                2 * 8,
            ),
        ] {
            let mined = raw_tx(&[0x11; 32], 1_000, SPENT);
            let mut bumps = vec![(HEIGHT, txid(&mined))];
            bumps.extend((1..5u8).map(|i| (HEIGHT + u32::from(i), [i; 32])));
            let mut bytes = beef(&bumps, &[], None);
            assert_eq!((bytes[4], bytes.pop()), (5, Some(0)));
            bytes[4] = 6;
            bytes.extend_from_slice(height);
            bytes.extend(levels);
            bytes.push(2);
            bytes.extend(entry(Some(0), &mined));
            bytes.extend(entry(None, &raw_tx(&txid(&mined), FEE, PAID)));
            all.push(Bundle::of(&says, bytes, &bumps, stops));
        }

        // Sound bytes, and a late spend refused or declined: the structure
        // read whole, then the scripts to that spend.
        let spending = |outputs: &[(u64, &[u8])], sequence: u32, lock_time: u32| {
            let outputs: Vec<(u64, Vec<u8>)> =
                outputs.iter().map(|(n, s)| (*n, s.to_vec())).collect();
            move |f: &Hash32| {
                let outputs: Vec<(u64, &[u8])> =
                    outputs.iter().map(|(n, s)| (*n, &s[..])).collect();
                vec![entry(
                    None,
                    &tx_of(&[(*f, 1, NONE, sequence)], &outputs, lock_time),
                )]
            }
        };
        let refused = elements + BEFORE;
        let plain = || spending(&[(500, SPENT)], max, 0);
        let (bytes, bumps) = late(&[], &[0x00], plain());
        all.push(Bundle::of("why: Script(", bytes, &bumps, refused));
        let (bytes, bumps) = late(&[], SPENT, spending(&[(501, SPENT)], max, 0));
        all.push(Bundle::of("why: CreatesValue", bytes, &bumps, refused));
        let p2sh = [&[0xa9u8, 0x14][..], &[5; 20], &[0x87]].concat();
        let (bytes, bumps) = late(&[], SPENT, spending(&[(500, &p2sh[..])], max, 0));
        all.push(Bundle::of("why: P2shOutput", bytes, &bumps, refused));
        let (bytes, bumps) = late(&[], SPENT, spending(&[(500, SPENT)], 0, 5));
        all.push(Bundle::of("check: Finality", bytes, &bumps, refused));
        let (bytes, bumps) = late(&[], SPENT, |f| {
            vec![entry(
                None,
                &tx_of(&[(*f, 5, NONE, max)], &[(500, SPENT)], 0),
            )]
        });
        all.push(Bundle::of(
            "why: OutputNotAvailable",
            bytes,
            &bumps,
            refused,
        ));
        // Two elements of 600,000 bytes on the stack at once.
        let wide = [0x00, 3, 0xc0, 0x27, 0x09, 0x80, 0x76, 0x6d, 0x51];
        let (bytes, bumps) = late(&[], &wide, plain());
        all.push(Bundle::of("why: Resource(", bytes, &bumps, refused));
        // Twenty steps under a budget of ten.
        let long = [&[0x51u8][..], &[0x61; 20]].concat();
        let (bytes, bumps) = late(&[], &long, plain());
        all.push(Bundle {
            work_units: 10,
            ..Bundle::of("resource: Work", bytes, &bumps, refused)
        });
        // Two late entries behind a second BUMP: a txid-only entry and its
        // spend; a mined coinbase and its spend.
        let stub = [0x44; 32];
        let (bytes, bumps) = late(&[(HEIGHT + 1, stub)], SPENT, |_| {
            vec![
                [&[2u8][..], &stub].concat(),
                entry(None, &tx_of(&[(stub, 0, NONE, max)], &[(1, SPENT)], 0)),
            ]
        });
        let two = (elements + 2) + (BEFORE + 2);
        all.push(Bundle::of("why: ParentIsTxidOnly", bytes, &bumps, two));
        let coinbase = tx_of(&[(null, max, &[0x51; 4][..], max)], &[(500, SPENT)], 0);
        let (bytes, bumps) = late(&[(HEIGHT + 1, txid(&coinbase))], SPENT, |_| {
            let id = txid(&coinbase);
            vec![
                entry(Some(1), &coinbase),
                entry(None, &tx_of(&[(id, 0, NONE, max)], &[(1, SPENT)], 0)),
            ]
        });
        all.push(Bundle::of("check: CoinbaseMaturity", bytes, &bumps, two));
        // Two mined outputs of all the money there is, and the spend of both.
        let all_money = 2_100_000_000_000_000;
        let rich = [[0x21u8; 32], [0x22; 32]].map(|prev| raw_tx(&prev, all_money, SPENT));
        let ids = [txid(&rich[0]), txid(&rich[1])];
        let more = [(HEIGHT + 1, ids[0]), (HEIGHT + 2, ids[1])];
        let (bytes, bumps) = late(&more, SPENT, |_| {
            let inputs = ids.map(|id| (id, 0, NONE, max));
            vec![
                entry(Some(1), &rich[0]),
                entry(Some(2), &rich[1]),
                entry(None, &tx_of(&inputs, &[(1, SPENT)], 0)),
            ]
        });
        let three = (elements + 4) + (BEFORE + 4);
        all.push(Bundle::of(
            "why: InputValueOutOfRange",
            bytes,
            &bumps,
            three,
        ));

        // The output's words, after the structure and before a script.
        let word = |says: &str, terms: Terms<'static>| Bundle {
            terms,
            ..Bundle::of(says, chain_bytes.clone(), &chain_bumps, 13)
        };
        all.push(word(
            "Underpaid",
            Terms {
                required_satoshis: FEE + 1,
                ..terms()
            },
        ));
        all.push(word(
            "WrongScript",
            Terms {
                expected_script: &[0x52; 25],
                ..terms()
            },
        ));
        all.push(word(
            "OutputMissing",
            Terms {
                output_index: 1,
                ..terms()
            },
        ));
        all.push(Bundle::of("NoTransaction", beef(&[], &[], None), &[], 0));
        let paid = raw_tx(&[0x11; 32], FEE, PAID);
        let subject = raw_tx(&txid(&paid), 1, SPENT);
        let bumps = [(HEIGHT, txid(&paid)), (HEIGHT + 1, txid(&subject))];
        let named = Some(txid(&subject));
        let bytes = beef(&bumps, &[(Some(1), subject), (Some(0), paid)], named);
        all.push(Bundle::of("SubjectNotLast", bytes, &bumps, 4));

        // The roots' words, after both readings.
        let other = [(HEIGHT, [7; 32])];
        all.push(Bundle::of(
            "RootMismatch",
            chain_bytes.clone(),
            &other,
            2 * 13,
        ));
        all.push(Bundle::of("HeaderLookupFailed", chain_bytes, &[], 2 * 13));
        all
    }

    /// For every bundle, the door's answer is the answer one whole read of it
    /// gives, whatever point the first request stopped at.
    #[tokio::test]
    async fn every_bundle_stopped_at_every_point_has_the_answer_of_one_whole_read() {
        let bundles = bundles();
        // Each kind of invalid bytes but one: the reading asks no root, so it
        // names none (`AskedAfter`); the roots are asked after it.
        for kind in Kind::ALL {
            let says = format!("kind: {kind:?}");
            assert_eq!(
                bundles.iter().any(|b| b.says == says),
                kind != Kind::RootNotCarried,
                "{says}"
            );
        }
        let mut faults = Vec::new();
        for b in &bundles {
            let (whole, stops) =
                at_every_stop(&b.says, &b.bytes, &b.headers, &b.terms, b.work_units).await;
            let said = format!("{whole:?}");
            if !said.contains(&b.says) || stops.len() != b.stops {
                faults.push(format!(
                    "{}: {said}; {} stops, not {}: {stops:?}",
                    b.says,
                    stops.len(),
                    b.stops
                ));
            }
        }
        assert!(faults.is_empty(), "{}", faults.join("\n"));
    }

    /// Three mined parents at `heights` and a payment of `satoshis` spending
    /// the first: one length whatever the heights and the amount.
    fn three_roots(heights: [u32; 3], satoshis: u64) -> (Vec<u8>, [Hash32; 3]) {
        let parents = [1u8, 2, 3].map(|i| raw_tx(&[i; 32], 1_000, SPENT));
        let ids = [0, 1, 2].map(|i| txid(&parents[i]));
        let bumps = [0, 1, 2].map(|i| (heights[i], ids[i]));
        let mut txs: Vec<(Option<u8>, Vec<u8>)> = (0..).map(Some).zip(parents).collect();
        txs.push((None, raw_tx(&ids[0], satoshis, PAID)));
        (beef(&bumps, &txs, None), ids)
    }

    /// Two bundles of one size, one after the other at one key under one etag.
    /// The count saved over the first serves the first: the second's roots are
    /// each asked, from its first, and its answer is one whole read's.
    #[tokio::test]
    async fn a_saved_count_serves_the_bundle_it_was_counted_over_and_no_other() {
        let h = HEIGHT;
        let (first, ids) = three_roots([h, h + 1, h + 2], FEE);
        let (carried, _) = three_roots([h - 3, h - 2, h - 1], FEE);
        let (not_carried, _) = three_roots([h - 4, h + 1, h + 2], FEE);
        let mut known: Vec<(u32, Hash32)> =
            (h - 3..).zip(ids.into_iter().cycle()).take(6).collect();
        known.push((h - 4, [7; 32]));
        let headers = Roots::of(&known);
        // The last root's lookup cannot answer: the other way a count is kept.
        let mut short = known.clone();
        short.retain(|(height, _)| *height != h + 2);
        let short = Roots::of(&short);

        for (second, asks) in [
            (&carried, vec![h - 3, h - 2, h - 1]),
            (&not_carried, vec![h - 4]),
        ] {
            assert_eq!(first.len(), second.len());
            let one = AtRest::Done(inline(second, &headers).await);
            for lookup_fails in [false, true] {
                let store = MemStore::with(KEY, &first);
                let stamp = store.stamp(KEY).await.unwrap();
                if lookup_fails {
                    assert!(matches!(
                        word(whole(&store, &short).await),
                        PaymentVerdict::Unverifiable(UnverifiableReason::HeaderLookupFailed { .. })
                    ));
                } else {
                    // The reading's stop, then two lookups.
                    store.chunk.set(40);
                    for _ in 0..2 {
                        let answer = pass(&store, &headers, 2).await;
                        assert!(matches!(answer, AtRest::Pending(_)), "{answer:?}");
                    }
                }
                let saved = Rest::from_binary(&store.state(KEY).unwrap()).unwrap();
                assert_eq!(saved.roots_asked, 2);
                store.put(KEY, second, "v1");
                assert_eq!(store.stamp(KEY).await.unwrap(), stamp, "one stamp");
                let asked = headers.asked().len();
                assert_eq!(whole(&store, &headers).await, one);
                assert_eq!(headers.asked()[asked..], asks);
                assert_eq!(store.state(KEY), None);
            }
        }
        assert_eq!(
            inline(&carried, &headers).await.word,
            PaymentVerdict::Verified { satoshis: FEE }
        );

        // The same bytes under another etag are the bundle it was counted over.
        let store = MemStore::with(KEY, &first);
        whole(&store, &short).await;
        store.put(KEY, &first, "v2");
        let asked = headers.asked().len();
        assert_eq!(
            word(whole(&store, &headers).await),
            PaymentVerdict::Verified { satoshis: FEE }
        );
        assert_eq!(headers.asked()[asked..], [h + 2]);
    }

    /// A count is held to the roots it covers as well as to the bytes.
    #[tokio::test]
    async fn a_saved_count_is_held_to_its_bytes_and_to_its_roots() {
        let (bytes, ids) = three_roots([HEIGHT, HEIGHT + 1, HEIGHT + 2], FEE);
        let roots: Vec<(u64, Hash32)> = (u64::from(HEIGHT)..).zip(ids).collect();
        let good = Rest {
            bundle: bsv_rs::primitives::sha256(&bytes),
            roots: roots_digest(&roots[..2]),
            roots_asked: 2,
        };
        let other_bytes = Rest {
            bundle: [0; 32],
            ..good.clone()
        };
        let other_roots = Rest {
            roots: roots_digest(&roots[1..]),
            ..good.clone()
        };
        let other_count = Rest {
            roots_asked: 1,
            ..good.clone()
        };
        let headers = Roots::of(&(HEIGHT..).zip(ids).collect::<Vec<_>>());
        for (state, asks) in [
            (good, 1),
            (other_bytes, 3),
            (other_roots, 3),
            (other_count, 3),
        ] {
            let store = MemStore::with(KEY, &bytes);
            store
                .states
                .borrow_mut()
                .insert(state_key(KEY), state.to_binary());
            let asked = headers.asked().len();
            assert_eq!(
                word(whole(&store, &headers).await),
                PaymentVerdict::Verified { satoshis: FEE }
            );
            assert_eq!(headers.asked().len() - asked, asks, "{state:?}");
        }
    }

    /// One request's readings are of one bundle: other bytes at the key by the
    /// second of them, under the same etag, are the source's error, no root is
    /// asked, and the same request again judges the bytes that are there.
    #[tokio::test]
    async fn the_readings_of_one_request_are_of_one_bundle() {
        let h = HEIGHT;
        let (first, ids) = three_roots([h, h + 1, h + 2], FEE);
        let (second, _) = three_roots([h, h + 1, h + 2], FEE - 1);
        let headers = Roots::of(&(h..).zip(ids).collect::<Vec<_>>());
        let store = MemStore::with(KEY, &first);
        // The structure, the subject, then the scripts.
        *store.then.borrow_mut() = Some((2, second.clone()));
        let clock = || 0u64;
        let slices = Slices {
            time: Slice {
                clock: &clock,
                millis: u64::MAX,
            },
            lookups: usize::MAX,
            inputs: u64::MAX,
            weight: u64::MAX,
            work_units: work_units_per_input(),
        };
        let answer = verify_at_rest(&store, KEY, &terms(), Some(&headers), &slices).await;
        assert!(matches!(answer, Err(DoorError::Source(_))), "{answer:?}");
        assert!(headers.asked().is_empty());
        assert_eq!(
            whole(&store, &headers).await,
            AtRest::Done(inline(&second, &headers).await)
        );
    }

    /// The object replaced between two requests, at every point the first can
    /// have stopped at: the answer is one whole read's of the bytes that took
    /// its place, and every root that read asks is asked after it did.
    #[tokio::test]
    async fn an_object_replaced_at_every_stop_has_the_answer_of_its_own_whole_read() {
        let h = HEIGHT;
        let (first, ids) = three_roots([h, h + 1, h + 2], FEE);
        let mut known: Vec<(u32, Hash32)> =
            (h - 3..).zip(ids.into_iter().cycle()).take(6).collect();
        known.push((h - 4, [7; 32]));
        let headers = Roots::of(&known);
        let mut points = BTreeSet::new();
        for (says, heights, satoshis) in [
            ("Verified", [h - 3, h - 2, h - 1], FEE),
            ("RootMismatch", [h - 4, h + 1, h + 2], FEE),
            ("RootMismatch", [h, h + 1, h - 4], FEE),
            ("Underpaid", [h, h + 1, h + 2], FEE - 1),
        ] {
            let (second, _) = three_roots(heights, satoshis);
            assert_eq!(first.len(), second.len());
            let before = headers.asked().len();
            let AtRest::Done(alone) = whole(&MemStore::with(KEY, &second), &headers).await else {
                panic!("a verdict");
            };
            let asks = headers.asked()[before..].to_vec();
            assert_eq!(alone, inline(&second, &headers).await);
            let one: Answer = Ok(alone);
            assert!(format!("{one:?}").contains(says), "{one:?}");
            let units = work_units_per_input();
            for millis in 1.. {
                let slices = (millis, u64::MAX, 1);
                let (_, stops) = requests(&first, &headers, &terms(), slices, units).await;
                for (i, at) in stops.iter().enumerate() {
                    points.insert((at.phase.name(), at.elements, at.roots_asked));
                    let mut objects = vec![&first[..]; i + 1];
                    objects.push(&second);
                    let before = headers.asked().len();
                    let (answer, _) =
                        requests_over(&objects, &headers, &terms(), slices, units).await;
                    assert_eq!(answer, one, "replaced after {at:?}");
                    // The first's roots carried so far, then the second's.
                    let asked = headers.asked()[before + at.roots_asked as usize..].to_vec();
                    assert_eq!(asked, asks, "replaced after {at:?}");
                }
                // The slice outlasts the reading: no later point is left.
                if stops.iter().all(|at| at.phase == Phase::Roots) {
                    break;
                }
            }
        }
        // Each reading after each of its seven elements, and two at the roots.
        assert_eq!(points.len(), 2 * 7 + 2, "{points:?}");
    }

    // ---- the node's confiscation form ----

    /// A first output's script of the node's confiscation form.
    const CONFISCATING: &[u8] = &[0x00, 0x6a, 0x04, 0x63, 0x66, 0x74, 0x78, 0x51];

    /// One input spending `prev:vout`, and `outputs`.
    fn raw_tx_to(prev: &Hash32, vout: u32, outputs: &[(u64, &[u8])]) -> Vec<u8> {
        let mut t = 1u32.to_le_bytes().to_vec();
        t.push(1);
        t.extend_from_slice(prev);
        t.extend_from_slice(&vout.to_le_bytes());
        t.push(0);
        t.extend_from_slice(&u32::MAX.to_le_bytes());
        varint(outputs.len() as u64, &mut t);
        for (satoshis, script) in outputs {
            t.extend_from_slice(&satoshis.to_le_bytes());
            varint(script.len() as u64, &mut t);
            t.extend_from_slice(script);
        }
        t.extend_from_slice(&0u32.to_le_bytes());
        t
    }

    /// `txs`, the first proven at `HEIGHT`, as an Atomic BEEF V2 and as a V1
    /// (whose proof flag follows the transaction).
    fn both_versions(txs: &[Vec<u8>]) -> [Vec<u8>; 2] {
        let proven = txid(&txs[0]);
        let entries: Vec<_> = txs
            .iter()
            .enumerate()
            .map(|(i, raw)| ((i == 0).then_some(0), raw.clone()))
            .collect();
        let v2 = beef(&[(HEIGHT, proven)], &entries, txs.last().map(|t| txid(t)));
        let mut v1 = beef(&[(HEIGHT, proven)], &[], None);
        v1[..4].copy_from_slice(&0xEFBE_0001u32.to_le_bytes());
        v1.pop(); // the count of no transaction
        varint(txs.len() as u64, &mut v1);
        for (i, raw) in txs.iter().enumerate() {
            v1.extend_from_slice(raw);
            v1.extend_from_slice(if i == 0 { &[1, 0][..] } else { &[0] });
        }
        [v2, v1]
    }

    /// The bundle's verdict, the same by every way in: inline in the three
    /// shapes, and at rest in one request and in as many as slices of no time
    /// take, whatever the size of a chunk.
    async fn by_every_way_in(bytes: &[u8], paid_at: u32, headers: &Roots) -> PaymentVerdict {
        let terms = Terms {
            output_index: paid_at,
            ..terms()
        };
        let mut words = Vec::new();
        for tx in shapes(bytes) {
            let carrier = Carrier::of(&tx).unwrap();
            let verdict = verify_inline(&carrier, &terms, Some(headers)).await;
            words.push(verdict.unwrap().word);
        }
        let clock = || 0u64;
        for (chunk, millis) in [(1_000, u64::MAX), (1_000, 0), (40, 0), (7, 0), (1, 0)] {
            let store = MemStore::with(KEY, bytes);
            store.chunk.set(chunk);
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
            let mut requests = 0;
            words.push(loop {
                requests += 1;
                assert!(requests < 100, "the requests end");
                match verify_at_rest(&store, KEY, &terms, Some(headers), &slices).await {
                    Ok(AtRest::Pending(_)) => {}
                    answer => break word(answer.unwrap()),
                }
            });
            assert_eq!(store.state(KEY), None, "a verdict leaves no state");
        }
        assert!(words.iter().all(|w| *w == words[0]), "{words:?}");
        words.remove(0)
    }

    /// The payment itself, or an ancestor with no proof, whatever the value of
    /// its first output: refused before the output is judged and before any
    /// root is asked. A box that owes no fee reads the structure alone.
    #[tokio::test]
    async fn a_fee_payment_whose_bundle_carries_a_confiscation_form_is_refused() {
        let parent = raw_tx(&[0x11; 32], 1_000, SPENT);
        let headers = Roots::of(&[(HEIGHT, txid(&parent))]);
        for value in [0, 1, 400] {
            let itself = raw_tx_to(&txid(&parent), 0, &[(value, CONFISCATING), (FEE, PAID)]);
            let ancestor = raw_tx_to(&txid(&parent), 0, &[(value, CONFISCATING), (500, SPENT)]);
            let after = raw_tx_to(&txid(&ancestor), 1, &[(FEE, PAID)]);
            for (of_the_form, paid_at, txs) in [
                (txid(&itself), 1, vec![parent.clone(), itself.clone()]),
                (txid(&ancestor), 0, vec![parent.clone(), ancestor, after]),
            ] {
                for bytes in both_versions(&txs) {
                    let word = by_every_way_in(&bytes, paid_at, &headers).await;
                    assert_eq!(word, confiscation_word(&of_the_form), "value {value}");
                    let tx = json!(bytes);
                    let carrier = Carrier::of(&tx).unwrap();
                    let terms = Terms {
                        output_index: paid_at,
                        ..terms()
                    };
                    let refused = judge_output_inline(&carrier, &terms).await.unwrap();
                    assert_eq!(refused, Some(word.into()), "before its scripts");
                    assert_eq!(structure_inline(&carrier).await, Ok(None));
                }
            }
        }
        assert!(headers.asked().is_empty(), "no root was asked");
    }

    /// A transaction of the form that carries a proof is not refused for it:
    /// an ancestor, and the payment itself.
    #[tokio::test]
    async fn a_proven_transaction_of_the_confiscation_form_is_not_refused_for_it() {
        let paid = PaymentVerdict::Verified { satoshis: FEE };
        for value in [0, 1, 400] {
            let ancestor = raw_tx_to(&[0x11; 32], 0, &[(value, CONFISCATING), (500, SPENT)]);
            let after = raw_tx_to(&txid(&ancestor), 1, &[(FEE, PAID)]);
            let itself = raw_tx_to(&[0x11; 32], 0, &[(value, CONFISCATING), (FEE, PAID)]);
            for (paid_at, txs) in [(0, vec![ancestor, after]), (1, vec![itself])] {
                let headers = Roots::of(&[(HEIGHT, txid(&txs[0]))]);
                for bytes in both_versions(&txs) {
                    assert_eq!(by_every_way_in(&bytes, paid_at, &headers).await, paid);
                }
            }
        }
    }

    /// The form is the first output's, at its script's front and whole: a
    /// payment with the bytes anywhere else is taken as before.
    #[tokio::test]
    async fn a_fee_payment_near_the_confiscation_form_is_taken() {
        let parent = raw_tx(&[0x11; 32], 1_000, SPENT);
        let headers = Roots::of(&[(HEIGHT, txid(&parent))]);
        let mut behind = vec![0x51];
        behind.extend_from_slice(CONFISCATING);
        let mut another = CONFISCATING.to_vec();
        another[6] ^= 1;
        for (paid_at, outputs) in [
            (0, [(FEE, PAID), (0, CONFISCATING)]),
            (1, [(0, &CONFISCATING[..6]), (FEE, PAID)]),
            (1, [(0, &behind[..]), (FEE, PAID)]),
            (1, [(0, &another[..]), (FEE, PAID)]),
        ] {
            let payment = raw_tx_to(&txid(&parent), 0, &outputs);
            for bytes in both_versions(&[parent.clone(), payment]) {
                assert_eq!(
                    by_every_way_in(&bytes, paid_at, &headers).await,
                    PaymentVerdict::Verified { satoshis: FEE }
                );
            }
        }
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

    /// The slice by the clock: a reading stops at the element in hand once the
    /// time is spent, and not before; and the next has no slice.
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
        let mut stops = Vec::new();
        loop {
            match verify_at_rest(&store, KEY, &terms(), Some(&headers), &slices)
                .await
                .unwrap()
            {
                AtRest::Pending(stopped) => stops.push(stopped.offset),
                AtRest::Done(verdict) => {
                    assert_eq!(verdict.word, PaymentVerdict::Verified { satoshis: FEE });
                    break;
                }
                AtRest::NotFound => panic!("the object is there"),
            }
        }
        // About 6,200 bytes in 40-byte chunks: the 50th fetch spends the
        // slice, 2,000 bytes in, and the element in hand is finished.
        assert_eq!(stops.len(), 1, "{stops:?}");
        assert!((1_961..=2_062).contains(&stops[0]), "{stops:?}");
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
    // same bytes, at every point a reading of the door's can stop. The parent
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

        /// The door's steps short of the output's word: the structure, the
        /// scripts, the roots.
        async fn before_the_output(bytes: &[u8], headers: &Roots) -> Result<String, String> {
            let value = json!(bytes);
            let carrier = Carrier::of(&value).ok_or("no carrier")?;
            match read(Pass::Structure, &mut carrier.chunks(0), None).await? {
                Reading::Valid(..) => {}
                Reading::Refused(v) => {
                    return Ok(format!("REFUSED structure {}", short(format!("{v:?}"))))
                }
                Reading::Paused(_) => return Err("paused".into()),
            }
            let whole = match read(Pass::Scripts, &mut carrier.chunks(0), None).await? {
                Reading::Valid(whole) => whole,
                Reading::Refused(v) => {
                    return Ok(format!("REFUSED scripts {}", short(format!("{v:?}"))))
                }
                Reading::Paused(_) => return Err("paused".into()),
            };
            match roots_word(&whole.roots, 0, None, headers, 0).await {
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

        /// The tip at the end of a reading of `pass`: the proof the reading
        /// lists, the subject's length, and the proof `paid_by` hands on (its
        /// line: none for a subject of 64 bytes).
        async fn tip_seen(
            bytes: &[u8],
            pass: Pass,
        ) -> Result<Option<(Option<u64>, usize, Option<u64>)>, String> {
            let value = json!(bytes);
            let carrier = Carrier::of(&value).ok_or("no carrier")?;
            match read(pass, &mut carrier.chunks(0), None).await? {
                Reading::Valid(whole) => {
                    let tip = whole.tip.ok_or("no tip")?;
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
        async fn every_sixty_four_byte_shape_at_every_stop_is_the_librarys_verdict() {
            for shape in shapes() {
                let name = shape.name;
                let bytes = written(&shape.beef);
                let library = verify_stream(&bytes[..], tracker_of(&shape.answers), None);
                let valid = matches!(library, Ok(Verdict::Valid { .. }));
                // (c) the tip, the same at the end of each pass, and the proof
                // handed on with it.
                let tips = [
                    tip_seen(&bytes, Pass::Structure).await.expect("a reading"),
                    tip_seen(&bytes, Pass::Scripts).await.expect("a reading"),
                ];
                if let [Some(structure), Some(scripts)] = &tips {
                    assert_eq!(structure, scripts, "{name}");
                }
                if let Some((_, _, handed)) = tips[0] {
                    assert_eq!(handed, shape.expect_proof, "{name}");
                }
                let headers = headers_of(&shape.answers);
                let before = before_the_output(&bytes, &headers).await.expect("a word");
                for (label, script, satoshis, meets) in &shape.terms {
                    let terms = Terms {
                        output_index: 0,
                        expected_script: script,
                        required_satoshis: *satoshis,
                    };
                    // (a) every stop comes to the answer of one whole read.
                    let name = format!("{name} [{label}]");
                    let (one, stops) =
                        at_every_stop(&name, &bytes, &headers, &terms, work_units_per_input())
                            .await;
                    assert!(!stops.is_empty(), "{name}: a reading stopped at least once");
                    // (b) the door's verdict held to the library's.
                    let door = if *meets {
                        matches!(&one, Ok(v) if matches!(v.word, PaymentVerdict::Verified { .. }))
                    } else {
                        before == "ACCEPTED"
                    };
                    assert_eq!(
                        door, valid,
                        "{name}: library {library:?}, door {one:?}, before the output {before}"
                    );
                }
            }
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
        /// request, and from every point a reading can stop at, at the door's
        /// terms and at terms the entry's own output meets. No reading of it
        /// ends valid, so the door hands no proof on with it.
        #[tokio::test]
        async fn a_64_byte_entry_naming_a_proof_that_does_not_carry_it_is_the_librarys_verdict_at_every_stop(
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
            let expected = refusal_word(library.clone());
            assert_eq!(tip_seen(&bytes, Pass::Structure).await, Ok(None));
            assert_eq!(tip_seen(&bytes, Pass::Scripts).await, Ok(None));
            for (label, script, satoshis, _) in [DOOR, OWN] {
                let terms = Terms {
                    output_index: 0,
                    expected_script: script,
                    required_satoshis: satoshis,
                };
                let name = format!("{NAME} [{label}]");
                let (one, stops) =
                    at_every_stop(&name, &bytes, &headers, &terms, work_units_per_input()).await;
                assert_eq!(one, Ok(expected.clone()), "{name}: the library's");
                assert!(!stops.is_empty(), "{name}: a reading stopped at least once");
            }
        }
    }
}
