//! `EngineIoSession` Durable Object — one DO instance per Engine.IO
//! session id (sid). Hosts both the HTTP polling transport and (after
//! upgrade) the hibernatable WebSocket.
//!
//! ## Phase B scope (current)
//!
//! BRC-103 mutual authentication is layered over the `authMessage`
//! Socket.IO event (see `auth.rs`). Inbound EVENTs are dispatched as:
//!   * `authMessage` → `auth::handle_auth_message`. On a successful
//!     `InitialRequest` the session flips to `Authenticated`. The
//!     follow-up `authenticated` General that populates the client's
//!     `serverIdentityKey` is DEFERRED until we receive (and verify)
//!     the client's first post-auth General — sending it earlier
//!     races the TS `Peer.processInitialResponse` async chain and the
//!     client's verify fails with `counterparty: undefined`. See
//!     `auth.rs` module docs for the full rationale.
//!   * Anything else, while `Unauthenticated`, is dropped. (Phase C
//!     will route post-auth events to `MessageHub` for joinRoom /
//!     leaveRoom / sendMessage / etc.)
//!
//! ## Lifecycle
//!
//! 1. Worker handshake (`GET /socket.io/?EIO=4&transport=polling` with
//!    no `sid`) creates a fresh sid, routes to a fresh DO, calls
//!    `open_handshake_response`. The body is the Engine.IO `0`
//!    open packet with the handshake JSON.
//! 2. Subsequent polling GETs hit `handle_polling_get` which long-polls
//!    the in-memory outbound queue for up to ~25 s.
//! 3. Polling POSTs hit `handle_polling_post` which decodes inbound
//!    Engine.IO packets and dispatches them.
//! 4. WebSocket upgrade GET (`transport=websocket&sid=<sid>`) hits
//!    `handle_ws_upgrade`; from then on inbound traffic flows through
//!    `websocket_message`. The polling buffer is drained to the socket
//!    immediately after the upgrade probe handshake.
//!
//! ## Concurrency model
//!
//! DOs are single-threaded JS event-loop hosts. We use `RefCell` for
//! interior mutability — there is no parallel access to mutate state.
//! In-flight fetches share state through the `RefCell`; the polling
//! GET handler observes pushes from the POST handler by polling the
//! cell with a 25 ms `Delay`.

use std::cell::RefCell;
use std::collections::VecDeque;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use worker::*;

use crate::engineio::attach::{AttachPort, Commit as AttachCommit, Gate as AttachGate, HubFault};
use crate::engineio::auth::{
    self, build_outbound_general, encode_event_payload, make_wallet, session_from_initial_response,
    AuthOutcome, SessionAuthState,
};
use crate::engineio::codec::{
    decode_polling_batch, encode_polling_batch, EngineIoPacket, SocketIoPacket,
};
use crate::session_lane::{
    Frame as LaneFrame, LineLevel, MirrorUpdate, Refusal as LaneRefusal, SessionLane,
};

/// How long a polling GET waits for the queue to fill before returning
/// with whatever (possibly nothing) is buffered. socket.io clients
/// poll on a ~25 s long-poll cadence by default; we mirror that.
const POLLING_LONG_POLL_MS: u64 = 25_000;

/// Internal poll interval inside the long-poll loop.
const POLLING_TICK_MS: u64 = 25;

/// The sid DO's durable name of the round a signed message has verified on
/// (0.8.14), beside `auth-rounds`: the upgrade reads both.
const VERIFIED_ROUND_KEY: &str = "auth-verified-round";

/// Engine.IO heartbeat parameters. Mirrors the reference socket.io
/// Node server defaults so an unmodified `socket.io-client@4.x` accepts
/// our handshake without tweaks.
pub(crate) const PING_INTERVAL_MS: u64 = 25_000;
/// 0.3.10: a pending alarm this much past its scheduled time is treated as
/// LOST by the repair path. LOW run 14 (2026-09-03 19:53Z) showed the
/// platform's loss LEAVES THE ROW: `get_alarm()` kept answering the tick's
/// scheduled time while the runtime never fired it, the client's nudge landed
/// 8 s past that time, and 0.3.8's 10 s grace read it as "merely late" — the
/// socket closed at 45 s with the nudge wasted. The runtime's real jitter is
/// sub-second; two seconds is generous.
pub(crate) const ALARM_LATE_GRACE_MS: u64 = 2_000;
/// 0.3.10: a ping is OVERDUE once this much more than the interval has passed
/// since the last one — the schedule is the truth, whatever the alarm row
/// says (a future alarm with an overdue ping is a chain that drifted; pinging
/// now and re-arming re-syncs it).
pub(crate) const PING_OVERDUE_GRACE_MS: u64 = 2_000;
const PING_TIMEOUT_MS: u64 = 20_000;
// The server heartbeat ticks every `PING_INTERVAL_MS`; a ping unanswered
// for `PING_TIMEOUT_MS` is judged dead at the very next tick, and the tick
// always lands before the CLIENT's own `pingInterval + pingTimeout` silence
// deadline — both hold by construction, pinned at compile time.
const _: () = assert!(PING_INTERVAL_MS > PING_TIMEOUT_MS); // the cadence judges an unanswered ping at the next tick
const _: () = assert!(PING_INTERVAL_MS < PING_INTERVAL_MS + PING_TIMEOUT_MS); // the tick lands before the client's silence deadline
/// The `maxPayload` the Engine.IO handshake names to the client: the most
/// bytes of one polling POST the relay reads
/// (`body_bounds::POLLING_POST_BODY_BYTES`).
pub(crate) const MAX_PAYLOAD: u64 = 1_000_000;

/// Active transport for this session.
///
/// Serializable so it can be persisted into the WS attachment alongside
/// the rest of the session state — see `PersistedSessionState` (M10 #61
/// Bug 1). Without persistence, a hibernation between the WS upgrade
/// and the next inbound packet drops `Transport::WebSocket` back to the
/// default `Polling`, breaking `send_or_enqueue`'s real-time WS path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
enum Transport {
    /// Engine.IO long-poll. Initial transport for every session — the
    /// client must explicitly upgrade to WebSocket. Default so a
    /// `WsAttachment::default()` is sane.
    #[default]
    Polling,
    /// The session has fully upgraded to WebSocket and the polling
    /// transport is closed.
    WebSocket,
    /// The client has sent the upgrade probe (`2probe`) over the new
    /// WS but has not yet committed with the `5` upgrade packet. Both
    /// transports are still considered live; the next polling GET
    /// returns `noop` to flush.
    UpgradePending,
}

/// Mutable per-session state. All access is synchronous from inside the
/// DO event loop, so a plain `RefCell` is sufficient.
struct SessionState {
    sid: String,
    transport: Transport,
    /// Whether the Socket.IO connect handshake has happened on the
    /// default namespace. Until this flips true we don't dispatch
    /// EVENTs, and the first thing we send back to the client is the
    /// CONNECT ack.
    connected: bool,
    /// Outbound packet queue, drained by long-poll or by the WS path.
    /// NOT persisted across hibernation — packets in flight at the
    /// moment of eviction are lost; the client retries.
    queue: VecDeque<EngineIoPacket>,
    /// Whether the session has been closed (received Close packet or
    /// explicit DISCONNECT). Future polls return immediately.
    closed: bool,
    /// BRC-103 auth state for this session (Phase B): the selected round.
    /// What the session acts and is served as is `verified_session()`.
    auth: SessionAuthState,
    /// The round a signed message, or a proven attach, has verified on
    /// (`auth::verified_session`).
    verified_round: Option<String>,
    /// Rooms this session has explicitly joined via `joinRoom`. Mirrors
    /// the raw-WS `SocketAttachment.joined_rooms` so we can persist
    /// across hibernation and (future) filter incoming broadcasts on
    /// the socket.io path. Currently MessageHub does the room-filter
    /// before fan-out, but persisting here keeps state intact through
    /// a wake so future hub wake-side filtering still works.
    joined_rooms: Vec<String>,
    /// Whether we've already sent the Phase B `authenticated` follow-up
    /// General to the client. We send it exactly once: the FIRST time
    /// the client successfully sends us a verified post-auth General.
    /// Sending it earlier (e.g. immediately after the InitialResponse)
    /// races the client's `processInitialResponse` async chain — the
    /// General arrives before the client's `peerSession.peerIdentityKey`
    /// is set, and `processGeneralMessage` fails verify with
    /// `counterparty: undefined`. Waiting for the client's first General
    /// guarantees the client has fully processed our InitialResponse
    /// (otherwise it couldn't have sent the General in the first place).
    authenticated_emitted: bool,
    /// See `WsAttachment::awaiting_pong_since_ms`.
    awaiting_pong_since_ms: Option<u64>,
    /// See `WsAttachment::last_ping_at_ms`.
    last_ping_at_ms: Option<u64>,
    /// See `WsAttachment::registry_refreshed_at_ms`. Carried here so
    /// `to_attachment()` (run on every persisted mutation, e.g. each pong)
    /// preserves it — LOW run 10 (2026-09-03) lost the heartbeat's refresh
    /// state exactly this way (a hard reset in `to_attachment`), and every
    /// broadcast subscriber went deaf 30 min after its last join while its
    /// socket kept answering pings.
    registry_refreshed_at_ms: Option<u64>,
    /// The SESSION LANE (bsv-low W-B, register row D10): minted when the
    /// handshake completes, `None` for a reference client that never uses
    /// it. Persisted in the attachment like `auth`: a hibernation wake must
    /// verify the next frame with the same `K` and the same counters.
    lane: Option<SessionLane>,
    /// bsv-low #443 step 4: whether this socket has spent its ONE `sessionAttach`
    /// (the gate's L1: an attach costs a hub counter and a hub round trip; a
    /// refused socket falls back to the handshake, never to a second attach).
    /// Persisted so a wake does not hand out another.
    attach_attempted: bool,
}

impl SessionState {
    fn new(sid: String) -> Self {
        Self {
            sid,
            transport: Transport::Polling,
            connected: false,
            queue: VecDeque::new(),
            closed: false,
            auth: SessionAuthState::default(),
            verified_round: None,
            joined_rooms: Vec::new(),
            authenticated_emitted: false,
            awaiting_pong_since_ms: None,
            last_ping_at_ms: None,
            registry_refreshed_at_ms: None,
            lane: None,
            attach_attempted: false,
        }
    }

    /// Build from a persisted attachment after a hibernation wake.
    /// `queue` and `closed` are intentionally NOT carried over — the
    /// queue holds in-flight bytes the client retries, and `closed`
    /// implies the session is being torn down so persistence isn't
    /// meaningful past that point.
    fn from_attachment(att: &WsAttachment) -> Self {
        Self {
            sid: att.sid.clone(),
            transport: att.transport,
            connected: att.connected,
            queue: VecDeque::new(),
            closed: false,
            auth: att.auth.clone(),
            verified_round: att.verified_round.clone(),
            joined_rooms: att.joined_rooms.clone(),
            authenticated_emitted: att.authenticated_emitted,
            awaiting_pong_since_ms: att.awaiting_pong_since_ms,
            last_ping_at_ms: att.last_ping_at_ms,
            registry_refreshed_at_ms: att.registry_refreshed_at_ms,
            // A lane of an earlier form serves nobody (`LANE_GENERATION`).
            lane: att.lane.clone().filter(SessionLane::is_proven),
            attach_attempted: att.attach_attempted,
        }
    }

    /// Snapshot the persisted slice as a fresh attachment for
    /// `WebSocket::serialize_attachment`. Called after every mutation
    /// of a persisted field.
    fn to_attachment(&self) -> WsAttachment {
        WsAttachment {
            sid: self.sid.clone(),
            connected: self.connected,
            transport: self.transport,
            auth: self.auth.clone(),
            verified_round: self.verified_round.clone(),
            joined_rooms: self.joined_rooms.clone(),
            authenticated_emitted: self.authenticated_emitted,
            awaiting_pong_since_ms: self.awaiting_pong_since_ms,
            // LOW run 10 (2026-09-03): the heartbeat's refresh state was a
            // hard reset here. Every pong re-persists the attachment through
            // this snapshot, so the registry entry was NEVER refreshed and
            // every broadcast subscriber went deaf exactly 30 min after its
            // last join (a live, ping-answering socket that received
            // nothing). Heartbeat state is session state like the rest.
            last_ping_at_ms: self.last_ping_at_ms,
            registry_refreshed_at_ms: self.registry_refreshed_at_ms,
            lane: self.lane.clone(),
            attach_attempted: self.attach_attempted,
        }
    }

    /// The session this connection acts and is served as (0.8.14): `None`
    /// until a signed message has verified on the selected round.
    fn verified_session(&self) -> Option<&SessionAuthState> {
        auth::verified_session(&self.auth, self.verified_round.as_deref())
    }

    /// The identity this session has verified (`auth::verified_identity`).
    fn verified_identity(&self) -> Option<&str> {
        auth::verified_identity(&self.auth, self.verified_round.as_deref())
    }

    /// Whether a push into `room_id` is this session's: the room's owner is
    /// the identity the hub pushes for, and the session is served it only as
    /// the identity it verified.
    fn serves_room(&self, room_id: &str) -> bool {
        crate::message_hub::room_identity(room_id)
            .is_some_and(|owner| self.verified_identity() == Some(owner))
    }

    /// The session's lane, where the identity it was minted for is the one
    /// the session verified; no lane otherwise.
    fn lane_in_use(&mut self) -> Option<&mut SessionLane> {
        let verified = auth::verified_identity(&self.auth, self.verified_round.as_deref())?;
        self.lane.as_mut().filter(|lane| lane.identity == verified)
    }

    /// Whether the lane is `identity`'s, on a session that verified it.
    fn lane_is_of(&self, identity: &str) -> bool {
        self.verified_identity() == Some(identity)
            && self.lane.as_ref().is_some_and(|l| l.identity == identity)
    }

    /// Take the selected round, and the round a signed message verified on
    /// where there is one. The identity then verified keeps its own lane and
    /// rooms; what is held for any other is cleared, and a cleared lane is
    /// returned.
    fn take_round(
        &mut self,
        current: SessionAuthState,
        verified_round: Option<String>,
    ) -> Option<SessionLane> {
        self.auth = current;
        if verified_round.is_some() {
            self.verified_round = verified_round;
        }
        if self.auth.is_authenticated() {
            self.connected = true;
        }
        let verified = self.verified_identity()?.to_string();
        let held = self.joined_rooms.len();
        self.joined_rooms
            .retain(|r| crate::message_hub::room_identity(r) == Some(verified.as_str()));
        if self.joined_rooms.len() != held {
            self.registry_refreshed_at_ms = None;
        }
        self.lane.take_if(|lane| lane.identity != verified)
    }

    /// The lane's verdict on one inbound frame. A lane serves the session that
    /// verified its identity: on any other the frame names no session.
    fn lane_verdict(
        &mut self,
        frame: Option<&LaneFrame>,
        now_ms: u64,
    ) -> std::result::Result<(String, String), LaneRefusal> {
        match (frame, self.lane_in_use()) {
            (None, _) => Err(LaneRefusal::Malformed),
            (Some(f), Some(lane)) => lane.verify_inbound(f, now_ms),
            (Some(_), None) => Err(LaneRefusal::UnknownSession),
        }
    }

    fn enqueue(&mut self, p: EngineIoPacket) {
        self.queue.push_back(p);
    }

    fn drain(&mut self) -> Vec<EngineIoPacket> {
        self.queue.drain(..).collect()
    }
}

/// Per-WS attachment. Survives hibernation (workers-rs 0.8 contract,
/// 2 KB cap). Mirrors the critical fields of `SessionState` so we can
/// rebuild the in-memory state on a cold-start wake.
///
/// **What we persist** (all required to keep Socket.IO + BRC-103 alive
/// across hibernation):
///   * `sid` — Engine.IO session id; needed for routing + handshake ack.
///   * `connected` — Whether Socket.IO CONNECT has been ack'd. Without
///     this, `is_connected()` returns false on wake and EVENTs (incl.
///     `authMessage`) are dropped before they can dispatch — the exact
///     bug behind M10 #61 Bug 1.
///   * `transport` — Polling / UpgradePending / WebSocket. Without this,
///     `send_or_enqueue` falls back to polling-queue mode after a wake
///     even though the WS is live, so broadcasts never land.
///   * `auth` — Full BRC-103 `SessionAuthState`. Loses the verified
///     `peer_identity_key` and signing nonces if not persisted, breaking
///     every signed General we emit afterwards.
///   * `verified_round` — The round a signed message has verified on. An
///     attachment without it serves nobody until the next one verifies.
///   * `joined_rooms` — Used by future broadcast-side filtering; persisted
///     here for parity with the raw-WS path's `SocketAttachment.joined_rooms`.
///   * `authenticated_emitted` — Phase B's deferred-emit flag. Without
///     persistence we'd re-emit `authenticated` after every wake.
///
/// **What we do NOT persist** (and that's correct):
///   * The polling outbound `queue` — real-time data; the client retries.
///   * The closed flag — once closed, the DO is going away anyway.
///
/// Sized check: the attachment payload is ~250 B baseline, +~70 B per
/// joined room. Well below the 2 KB cap.
///
/// Serde defaults make older attachments (from before M10 #61 Bug 1
/// landed) deserialize cleanly into a sensible blank session — they
/// just won't auto-restore mid-session, which is fine since those
/// sessions predate the fix anyway.
#[derive(Serialize, Deserialize, Default, Debug)]
struct WsAttachment {
    sid: String,
    #[serde(default)]
    connected: bool,
    #[serde(default)]
    transport: Transport,
    #[serde(default)]
    auth: SessionAuthState,
    /// See `SessionState::verified_round` (0.8.14).
    #[serde(default)]
    verified_round: Option<String>,
    #[serde(default)]
    joined_rooms: Vec<String>,
    #[serde(default)]
    authenticated_emitted: bool,
    /// Engine.IO v4 SERVER heartbeat (2026-09-02): when the last server
    /// `2` ping went out and is still unanswered (`None` once the client's
    /// `3` arrives). Lives in the attachment so a hibernated DO's alarm can
    /// judge the socket without `inner`.
    #[serde(default)]
    awaiting_pong_since_ms: Option<u64>,
    /// When the last server `2` ping went out (0.3.8). The heartbeat REPAIR
    /// (`ensure_heartbeat`) judges from it whether a socket whose alarm has
    /// vanished is owed a ping now or an alarm later.
    #[serde(default)]
    last_ping_at_ms: Option<u64>,
    /// When this socket's broadcast-registry entry was last refreshed
    /// (0.3.8 — replaces the 0.3.5 ping COUNTER, whose clobber and ordering
    /// bugs cost three releases in one day). A socket holding a
    /// `broadcast-*` room refreshes every `REGISTRY_REFRESH_EVERY_MS`, judged
    /// by TIME from whichever tick runs, so the subscription lives exactly as
    /// long as the socket and there is no count to reset (the registry's
    /// window was a 10-minute assumption from the pre-heartbeat world).
    #[serde(default)]
    registry_refreshed_at_ms: Option<u64>,
    /// The session lane (bsv-low W-B, D10): the id, `K` (hex), the identity,
    /// the two counters and the expiry, ~330 B of the 2 KB attachment cap
    /// (pinned: `the_attachment_with_a_lane_and_rooms_stays_under_the_cap`).
    /// Absent on an attachment written before 0.3.21, and for every
    /// reference client.
    #[serde(default)]
    lane: Option<SessionLane>,
    /// See `SessionState::attach_attempted` (0.3.22).
    #[serde(default)]
    attach_attempted: bool,
}

impl WsAttachment {
    /// See `SessionState::verified_session`: the same rule for the heartbeat,
    /// which reads the attachment.
    fn verified_session(&self) -> Option<&SessionAuthState> {
        auth::verified_session(&self.auth, self.verified_round.as_deref())
    }
}

/// An identity a session has moved on from: its hub is told as at a close, the
/// lane it held revoked with it.
struct LeftIdentity {
    identity: String,
    lane_id: Option<String>,
}

/// Record a `joinRoom` / `leaveRoom` in the SESSION's own room list — the list
/// the heartbeat alarm reads from the attachment to decide whether this socket
/// keeps a broadcast-registry entry alive (`alarm`: `att.joined_rooms …
/// BROADCAST_BOX_MARKER`). LOW run 11 (2026-09-03): this list was declared,
/// persisted and READ, but never WRITTEN — only the per-identity hub tracked
/// rooms — so the heartbeat refresh never ran once (228 alarms, 0 refreshes in
/// 28 minutes) and every broadcast subscriber went deaf exactly 30 minutes after
/// its join, even after the counter itself was made to survive (0.3.5).
/// Returns true when the list changed (the caller persists the attachment).
/// A join is recorded only once the hub confirmed it (`joinedRoom`), so a
/// refused join (wrong owner) can never keep a registry entry alive.
pub(crate) fn record_room_membership(
    rooms: &mut Vec<String>,
    event_name: &str,
    data: &Value,
    hub_confirmed_join: bool,
) -> bool {
    let Some(room) = data.as_str() else {
        return false;
    };
    match event_name {
        "joinRoom" => {
            if !hub_confirmed_join || rooms.iter().any(|r| r == room) {
                return false;
            }
            rooms.push(room.to_string());
            true
        }
        "leaveRoom" => {
            let before = rooms.len();
            rooms.retain(|r| r != room);
            rooms.len() != before
        }
        _ => false,
    }
}

/// Body for `/internal/socketio-broadcast` (Phase C). Posted by the
/// per-identity MessageHub when an HTTP `POST /sendMessage` (or any
/// other write path) needs to fan out to socket.io subscribers.
/// Wire shape mirrors the raw-WS push envelope (`PushBody` in
/// `message_hub.rs`) so the same `body` semantics apply: the
/// original-shape body the sender posted is forwarded verbatim into
/// the `sendMessage` event payload.
#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct BroadcastBody {
    room_id: String,
    sender: String,
    message_id: String,
    body: Value,
    /// Socket.io event to emit (#40): defaults to `sendMessage` (the
    /// original broadcast shape). The hub sets `peerLeft` for presence
    /// fan-out; `authsocket_event_name` room-suffixes it the same way.
    #[serde(default)]
    event: Option<String>,
}

/// One outbound socket.io event the EngineIoSession should encode as a
/// signed General + send back to the client. Mirrors
/// `message_hub::OutboundEvent`.
#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
struct OutboundSocketIoEvent {
    event_name: String,
    data: Value,
}

/// Response from `MessageHub::handle_socketio_event`.
#[derive(Deserialize, Debug)]
struct HubEventResponse {
    #[serde(default)]
    outbound: Vec<OutboundSocketIoEvent>,
}

#[durable_object]
pub struct EngineIoSession {
    state: State,
    /// Worker bindings — needed for the BRC-103 driver to read the
    /// `SERVER_PRIVATE_KEY` secret on every authMessage dispatch
    /// (Phase B). Cached on the DO instance; survives across requests
    /// but, like the in-memory session state, is recreated when the DO
    /// is evicted (the secret is re-read on the next constructor run).
    env: Env,
    /// In-memory mutable session state. Never populated from storage in
    /// Phase A/B — sessions are non-persistent (they live only as long
    /// as the DO is in memory). This matches the reference socket.io
    /// Node server behavior: a server restart drops live sessions and
    /// the client reconnects with a fresh sid.
    inner: RefCell<Option<SessionState>>,
    /// When the inbound frame now being handled reached this DO (message box
    /// #44: an attach's line counts its milliseconds from here).
    frame_at_ms: std::cell::Cell<Option<u64>>,
}

/// What the server heartbeat does on one alarm tick for one upgraded socket.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum HeartbeatAction {
    /// Send `2`; the client owes a `3` within `PING_TIMEOUT_MS`.
    Ping,
    /// The previous `2` is still unanswered past `PING_TIMEOUT_MS` — the
    /// peer is gone; close so the client (or its absence) is honest.
    Close,
}

/// Engine.IO v4 puts the heartbeat on the SERVER: it sends `2` every
/// `pingInterval` and the client answers `3`; a client that hears no ping
/// for `pingInterval + pingTimeout` closes the transport ("ping timeout")
/// and reconnects — through polling, then a fresh upgrade. Before 2026-09-02
/// this DO advertised the interval in its handshake and never pinged, so
/// every browser socket died 45 s after its upgrade: a polling burst, a
/// BRC-103 re-auth and a re-upgrade every 45 s, all hand long (LOW's
/// survivor census: 354 socket.io long-poll requests in 37 min for ONE
/// idle seat; D4's http-first whole hand). This is the pure schedule the
/// alarm runs; it is tested below.
fn heartbeat_on_alarm(
    now_ms: u64,
    awaiting_pong_since_ms: Option<u64>,
    timeout_ms: u64,
) -> HeartbeatAction {
    match awaiting_pong_since_ms {
        Some(since) if now_ms.saturating_sub(since) >= timeout_ms => HeartbeatAction::Close,
        _ => HeartbeatAction::Ping,
    }
}

/// What a wake that finds no heartbeat alarm pending owes the socket (0.3.8).
/// Cloudflare's alarm is at-least-once on paper, but LOW runs 12 and 13
/// (2026-09-03) each recorded a COMPLETED tick re-delivered ~300 ms later as
/// `canceled` (0 ms of wall time) with no alarm left behind: the server
/// stopped pinging and the client closed a perfectly live socket 45 s later
/// ("ping timeout"), once per ~100 ticks. The alarm chain must not be the
/// heartbeat's only driver: every inbound frame and every delivery re-checks
/// it (`ensure_heartbeat`), and the client nudges when the server is late.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HeartbeatRepair {
    /// An alarm is pending (or only slightly late): nothing to do.
    Armed,
    /// The next ping is overdue: ping now, then arm a full interval out.
    PingNow,
    /// The next ping is not yet due: arm for the remainder.
    ArmIn(u64),
}

/// `alarm_at_ms` is the pending alarm's scheduled time, if the storage holds one.
pub(crate) fn heartbeat_repair(
    now_ms: u64,
    last_ping_at_ms: Option<u64>,
    alarm_at_ms: Option<u64>,
) -> HeartbeatRepair {
    // The SCHEDULE is the truth (0.3.10): a ping overdue by more than the
    // grace means the tick did not run, whatever the alarm row says. A socket
    // with NO ping yet is not overdue (0.3.11: a fresh upgrade has its first
    // alarm pending and no ping — LOW run 15 logged a spurious "REPAIRED …
    // pinging now" per socket at join); a pre-0.3.8 attachment with no ping
    // and no alarm still falls through to `PingNow` below.
    let ping_overdue = last_ping_at_ms.is_some_and(|last| {
        now_ms.saturating_sub(last) >= PING_INTERVAL_MS + PING_OVERDUE_GRACE_MS
    });
    if ping_overdue {
        return HeartbeatRepair::PingNow;
    }
    if let Some(at) = alarm_at_ms {
        if at.saturating_add(ALARM_LATE_GRACE_MS) >= now_ms {
            return HeartbeatRepair::Armed;
        }
    }
    match last_ping_at_ms {
        Some(last) if now_ms.saturating_sub(last) < PING_INTERVAL_MS => {
            HeartbeatRepair::ArmIn(last + PING_INTERVAL_MS - now_ms)
        }
        _ => HeartbeatRepair::PingNow,
    }
}

/// A TEST-ONLY knob's effective `n` (0 = off): honored only when the deploy's
/// beta marker is present and names a beta resource — `R2_BUCKET_NAME`
/// containing `beta` (prod's bucket does not) — so a `secret put` of the knob's
/// name on the production worker does nothing.
pub(crate) fn test_knob_n(beta_marker: Option<&str>, value: Option<&str>) -> u64 {
    let marker_ok = beta_marker.is_some_and(|m| m.contains("beta"));
    if !marker_ok {
        return 0;
    }
    value
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

/// 0.6.2: the heartbeat renews this session's lease on its hub's registry
/// entry once in every `SOCKETIO_SUB_LEASE_REFRESH_MS` window, judged by TIME
/// from the previous ping (the ping that opens a window renews; no state of
/// its own to clobber). An unknown previous ping is due.
pub(crate) fn hub_lease_renewal_due(now_ms: u64, last_ping_at_ms: Option<u64>) -> bool {
    let window = crate::message_hub::SOCKETIO_SUB_LEASE_REFRESH_MS;
    last_ping_at_ms.is_none_or(|last| last / window != now_ms / window)
}

/// The broadcast-registry entry is refreshed by TIME (0.3.8), never by a
/// ping count: an unknown last refresh is due (the first tick after a deploy
/// re-registers once — harmless).
pub(crate) fn registry_refresh_due(now_ms: u64, refreshed_at_ms: Option<u64>) -> bool {
    refreshed_at_ms.is_none_or(|t| {
        now_ms.saturating_sub(t) >= crate::broadcast_registry::REGISTRY_REFRESH_EVERY_MS
    })
}

impl EngineIoSession {
    /// TEST-ONLY fault injector (0.3.8): `HEARTBEAT_TEST_LOSE_ALARM_AFTER_PONG_EVERY=<n>`
    /// deletes the heartbeat alarm right AFTER every n-th tick's pong has been
    /// handled — the platform's lost-alarm class (LOW runs 12/13) with its REAL
    /// timing: the loss lands ~300 ms after the tick, i.e. after the pong, so
    /// no inbound frame follows to repair it and only the client's nudge can.
    /// (A first cut skipped the arm inside the alarm handler; the pong 40 ms
    /// later repaired that every time — belt one proven, fault unfaithful.)
    /// Never set in a production config; absent or 0 = off. Logs on every loss.
    async fn test_lose_alarm_after_pong(&self, now_ms: u64) {
        // Honored ONLY on a deploy that carries the beta marker (the beta R2
        // bucket name): a knob read through `env.var` is also settable by
        // `wrangler secret put` or a dashboard edit on the PRODUCTION worker,
        // so without the marker the name is inert whatever its value.
        let marker = self.env.var("R2_BUCKET_NAME").ok().map(|v| v.to_string());
        let value = self
            .env
            .var("HEARTBEAT_TEST_LOSE_ALARM_AFTER_PONG_EVERY")
            .ok()
            .map(|v| v.to_string());
        let n = test_knob_n(marker.as_deref(), value.as_deref());
        if n == 0 || !(now_ms / PING_INTERVAL_MS).is_multiple_of(n) {
            return;
        }
        console_log!(
            "EngineIoSession: TEST KNOB HEARTBEAT_TEST_LOSE_ALARM_AFTER_PONG_EVERY={n} — deleting the heartbeat alarm after this pong (fault injection)"
        );
        let _ = self.state.storage().delete_alarm().await;
    }

    /// 0.3.8: a wake of ANY kind (an inbound frame, a delivery) re-checks the
    /// heartbeat alarm and repairs a lost chain — see `heartbeat_repair`.
    /// One storage read per wake; the alarm is this DO's only alarm.
    async fn ensure_heartbeat(&self, ws: &WebSocket) -> Option<HeartbeatRepair> {
        let Ok(Some(mut att)) = ws.deserialize_attachment::<WsAttachment>() else {
            return None;
        };
        if att.sid.is_empty() || !matches!(att.transport, Transport::WebSocket) {
            return None; // the upgrade commit arms the first alarm itself
        }
        let now = Date::now().as_millis();
        let alarm_at = match self.state.storage().get_alarm().await {
            Ok(a) => a.and_then(|t| u64::try_from(t).ok()),
            Err(e) => {
                console_log!("EngineIoSession: heartbeat get_alarm failed: {e}");
                return None;
            }
        };
        let since_last = att.last_ping_at_ms.map_or(0, |l| now.saturating_sub(l));
        let decision = heartbeat_repair(now, att.last_ping_at_ms, alarm_at);
        match decision {
            HeartbeatRepair::Armed => {}
            HeartbeatRepair::ArmIn(ms) => {
                console_log!(
                    "EngineIoSession: heartbeat REPAIRED sid={} — no alarm pending (last ping {since_last} ms ago, alarm_at={alarm_at:?}); arming in {ms} ms",
                    att.sid
                );
                if let Err(e) = self
                    .state
                    .storage()
                    .set_alarm(Duration::from_millis(ms))
                    .await
                {
                    console_log!("EngineIoSession: heartbeat repair set_alarm failed: {e}");
                }
            }
            HeartbeatRepair::PingNow => {
                console_log!(
                    "EngineIoSession: heartbeat REPAIRED sid={} — no alarm pending (last ping {since_last} ms ago, alarm_at={alarm_at:?}); pinging now",
                    att.sid
                );
                let ping = EngineIoPacket::Ping(String::new()).encode();
                if ws.send_with_str(&ping).is_ok() {
                    att.awaiting_pong_since_ms = Some(now);
                    att.last_ping_at_ms = Some(now);
                    if let Err(e) = ws.serialize_attachment(&att) {
                        console_log!(
                            "EngineIoSession: heartbeat repair attachment persist failed: {e}"
                        );
                    }
                    if let Some(state) = self.inner.borrow_mut().as_mut() {
                        state.awaiting_pong_since_ms = Some(now);
                        state.last_ping_at_ms = Some(now);
                    }
                }
                self.arm_heartbeat_alarm().await;
            }
        }
        Some(decision)
    }

    /// Arm (or re-arm) the heartbeat alarm one `PING_INTERVAL_MS` out. The
    /// heartbeat is this DO's only alarm, so replacing is always right.
    async fn arm_heartbeat_alarm(&self) {
        if let Err(e) = self
            .state
            .storage()
            .set_alarm(Duration::from_millis(PING_INTERVAL_MS))
            .await
        {
            console_log!("EngineIoSession: heartbeat set_alarm failed: {e}");
        }
    }

    /// Drop the alarm once no socket is attached (a hibernated DO with no
    /// sockets must not keep waking).
    async fn disarm_heartbeat_if_idle(&self) {
        if self.state.get_websockets().is_empty() {
            let _ = self.state.storage().delete_alarm().await;
            // 0.3.26 (bsv-low #495): the census is re-read AFTER the delete —
            // a socket attached between the two reads keeps its heartbeat
            // (a transient empty read must never silence a live socket).
            if !self.state.get_websockets().is_empty() {
                console_log!(
                    "EngineIoSession: heartbeat re-armed — a socket attached under the idle disarm"
                );
                self.arm_heartbeat_alarm().await;
            }
        }
    }

    /// The client's `3`: the socket is alive; clear the pending ping on the
    /// socket's attachment (the hibernation truth) and on `inner`.
    fn note_pong(&self, ws: Option<&WebSocket>) {
        if let Some(state) = self.inner.borrow_mut().as_mut() {
            state.awaiting_pong_since_ms = None;
        }
        if let Some(socket) = ws {
            if let Ok(Some(mut att)) = socket.deserialize_attachment::<WsAttachment>() {
                att.awaiting_pong_since_ms = None;
                if let Err(e) = socket.serialize_attachment(&att) {
                    console_log!("EngineIoSession: pong attachment persist failed: {e}");
                }
            }
        }
    }
}

impl DurableObject for EngineIoSession {
    fn new(state: State, env: Env) -> Self {
        Self {
            state,
            env,
            inner: RefCell::new(None),
            frame_at_ms: std::cell::Cell::new(None),
        }
    }

    async fn fetch(&self, mut req: Request) -> Result<Response> {
        // The DO accepts:
        //   * `GET /socket.io/?...&transport=polling[&sid=...]`
        //   * `POST /socket.io/?...&transport=polling&sid=...`
        //   * `GET /socket.io/?...&transport=websocket&sid=...` (Upgrade)
        //   * `GET /__init?sid=<sid>` — internal initialiser sent by
        //     the Worker the first time we land on a fresh sid, so the
        //     DO knows its sid before any client packet arrives.

        let url = req.url()?;
        let path = url.path().to_string();
        let qp: std::collections::HashMap<String, String> = url
            .query_pairs()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();

        if path == "/__init" {
            return self.handle_init(&qp).await;
        }
        // 0.3.26 (bsv-low #495): a fetch is a wake too — the polling transport
        // and the Worker→DO paths repair a lost heartbeat chain on every
        // attached socket, as every inbound frame and every delivery already
        // do (`ensure_heartbeat` is a no-op for a socket without the upgrade).
        for ws in self.state.get_websockets() {
            self.ensure_heartbeat(&ws).await;
        }

        // M10 #61 Phase C — internal broadcast endpoint posted to by the
        // per-identity MessageHub when a fan-out for this socket.io sid
        // is required. Worker→DO only; the public internet cannot
        // address DOs directly.
        if req.method() == Method::Post && path == "/internal/socketio-broadcast" {
            return self.handle_socketio_broadcast(&mut req).await;
        }

        // Initialise from query if the DO doesn't yet know its sid.
        // Either the worker just routed a fresh handshake here (no sid
        // yet) or it routed a follow-up polling/WS request and we're
        // re-hydrating after an eviction.
        self.ensure_inner(&qp);
        if req.method() == Method::Post && path == "/internal/auth-round" {
            let input: auth::PollingAuthInput = req.json().await?;
            let (outcome, state, left) = self.auth_round(&input.message, input.completed).await?;
            self.leave_identity(left).await;
            return Response::from_json(&(outcome, state));
        }

        let upgrade_hdr = req
            .headers()
            .get("upgrade")
            .ok()
            .flatten()
            .unwrap_or_default();
        let is_upgrade = upgrade_hdr.eq_ignore_ascii_case("websocket");

        let transport = qp.get("transport").map(String::as_str).unwrap_or("");

        if is_upgrade && transport == "websocket" {
            return self.handle_ws_upgrade(req).await;
        }

        match (req.method(), transport) {
            (Method::Get, "polling") => self.handle_polling_get(&qp).await,
            (Method::Post, "polling") => self.handle_polling_post(&mut req).await,
            _ => Response::error(
                "EngineIoSession: only polling/websocket transports are supported",
                400,
            ),
        }
    }

    async fn websocket_message(
        &self,
        ws: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        // message box #44: an attach's elapsed time runs from here.
        self.frame_at_ms.set(Some(Date::now().as_millis()));
        // Recover the full persisted session state from the WS
        // attachment so we can re-hydrate after a hibernation wake.
        // M10 #61 Bug 1: previously we only pulled `sid` and rebuilt a
        // blank `SessionState`, dropping `connected`/`auth`/etc. and
        // breaking the EVENT-before-CONNECT guard plus all signed
        // emits.
        // message box #44: a frame this DO cannot read as an event (no
        // attachment, binary, undecodable) writes the attach's line at warn,
        // `outcome=dropped reason=undecoded.<why>`: it may have been an attach.
        let attachment = match ws.deserialize_attachment::<WsAttachment>() {
            Ok(Some(a)) if !a.sid.is_empty() => a,
            Ok(_) => {
                self.undecoded_line("undecoded.no-attachment", None);
                return Ok(());
            }
            Err(e) => {
                self.undecoded_line("undecoded.attachment-unreadable", None);
                return Err(e);
            }
        };
        if self.inner.borrow().is_none() {
            *self.inner.borrow_mut() = Some(SessionState::from_attachment(&attachment));
            console_log!(
                "EngineIoSession: rehydrated on ws message sid={} connected={} authenticated={}",
                attachment.sid,
                attachment.connected,
                attachment.auth.is_authenticated()
            );
        }

        // 0.3.8: every inbound frame re-checks the heartbeat alarm BEFORE it
        // is dispatched — a lost chain is repaired by the next thing the
        // client says (its pong, a nudge `6`, any event).
        let repair = self.ensure_heartbeat(&ws).await;

        let text = match message {
            WebSocketIncomingMessage::String(s) => s,
            WebSocketIncomingMessage::Binary(_) => {
                // Engine.IO binary frames are out of scope for Phase A
                // (the AuthSocket transport is text-only).
                self.undecoded_line("undecoded.binary", Some(&attachment.sid));
                return Ok(());
            }
        };

        // A WS frame carries a single Engine.IO packet (no `\x1e`
        // separation — that's polling-only).
        let pkt = match EngineIoPacket::decode(&text) {
            Ok(p) => p,
            Err(_) => {
                self.undecoded_line("undecoded.engineio", Some(&attachment.sid));
                return Ok(());
            }
        };
        let was_pong = matches!(pkt, EngineIoPacket::Pong(_));
        if matches!(pkt, EngineIoPacket::Noop) {
            // 0.3.10: a client `6` is the heartbeat NUDGE (bsv-low
            // `heartbeatNudge.ts`: the server ping is 8 s late) — its outcome
            // is logged so a tail shows the class in the wild, repaired or not.
            console_log!("EngineIoSession: heartbeat nudge received — check: {repair:?}");
        }
        self.handle_engineio_packet(pkt, Some(&ws)).await;
        if was_pong {
            self.test_lose_alarm_after_pong(Date::now().as_millis())
                .await;
        }
        Ok(())
    }

    async fn websocket_close(
        &self,
        ws: WebSocket,
        code: usize,
        reason: String,
        was_clean: bool,
    ) -> Result<()> {
        // 0.3.23 (bsv-low #466, 2026-09-19): NAME the close. An idle games
        // page's socket dropped twice in 30 min with pongs answered 14 s and
        // 22 s before each close and no server close path taken; the runtime's
        // bare "close" event line carried no code, so the relay side could not
        // say whether the peer closed (1000/1001 + a reason), the network died
        // (1006, unclean) or the platform relocated the object. One line, the
        // sid beside it, before the teardown.
        let sid = ws
            .deserialize_attachment::<WsAttachment>()
            .ok()
            .flatten()
            .map(|a| a.sid)
            .unwrap_or_default();
        console_log!(
            "EngineIoSession: WS closed sid={sid} code={code} clean={was_clean} reason={:?}",
            reason.chars().take(120).collect::<String>()
        );
        self.teardown_ws_transport(&ws).await;
        let mirror_code = u16::try_from(code).ok().filter(|c| *c >= 1000);
        let _ = ws.close(mirror_code.or(Some(1000)), Some(reason.as_str()));
        self.disarm_heartbeat_if_idle().await;
        Ok(())
    }

    async fn websocket_error(&self, ws: WebSocket, error: Error) -> Result<()> {
        console_log!("EngineIoSession: WS error: {error}");
        // #225: an ABRUPT drop (network death, killed tab, TCP reset) can
        // surface here instead of — or as well as — `websocket_close`.
        // Before this handler ran the teardown, an error-only drop left
        // the `socketio_sub:<sid>` registry entry on the per-identity
        // MessageHub alive forever: `/presence` kept reporting
        // `present:true` AND no `peerLeft` ever reached the room peer
        // (the 2026-07-21 LOW incident shape — a mid-hand tab close the
        // staying player never heard about). Run the exact same teardown
        // as a graceful close; it is idempotent across a close+error
        // double-fire (the hub deletes the registry entry on the first
        // unregister, so the second finds no memberships to notify).
        // Best-effort mirror-close so the runtime fully releases the
        // socket; errors ignored (the socket is usually already gone).
        self.teardown_ws_transport(&ws).await;
        let _ = ws.close(Some(1000), Some("error"));
        Ok(())
    }

    /// The Engine.IO server heartbeat tick (see `heartbeat_on_alarm`). Runs
    /// from the WebSocket attachments so it is correct after hibernation;
    /// re-arms itself while any upgraded socket is attached.
    async fn alarm(&self) -> Result<Response> {
        let sockets = self.state.get_websockets();
        let now = Date::now().as_millis();
        let mut any_attached = false;
        // ARM FIRST (0.3.8): the next tick is scheduled before any await in
        // this handler, so a re-delivery or reset mid-handler never finds
        // nothing scheduled; the trailing arm below re-arms after the work.
        if !sockets.is_empty() {
            self.arm_heartbeat_alarm().await;
        }
        for ws in sockets {
            let Ok(Some(mut att)) = ws.deserialize_attachment::<WsAttachment>() else {
                continue;
            };
            if att.sid.is_empty() {
                continue;
            }
            any_attached = true;
            if !matches!(att.transport, Transport::WebSocket) {
                continue; // still upgrading: the polling side carries liveness until `5`
            }
            match heartbeat_on_alarm(now, att.awaiting_pong_since_ms, PING_TIMEOUT_MS) {
                HeartbeatAction::Close => {
                    console_log!(
                        "EngineIoSession: heartbeat — no pong within {PING_TIMEOUT_MS} ms, closing sid={}",
                        att.sid
                    );
                    // The heartbeat is the DETERMINISTIC detector of a dead
                    // client: an abruptly-killed peer sends no close frame, so
                    // the runtime's `websocket_close` may not fire promptly —
                    // this ping-timeout IS the departure. Run the SAME teardown
                    // graceful/error close run (`unregister_with_message_hub` →
                    // the hub's debounced, told-state-deduped `peerLeft`), so
                    // the COUNTERPARTY is told their opponent left, as an EVENT,
                    // within one ping window (never a poll). Idempotent: a later
                    // real `websocket_close` re-runs it and the hub dedupes.
                    self.teardown_ws_transport(&ws).await;
                    let _ = ws.close(Some(1000), Some("ping timeout"));
                }
                HeartbeatAction::Ping => {
                    let ping = EngineIoPacket::Ping(String::new()).encode();
                    match ws.send_with_str(&ping) {
                        Ok(()) => {
                            // 0.6.2: the hub lease, judged from the previous
                            // ping before it is overwritten (no new state).
                            // The lease and the registry are the verified
                            // identity's (0.8.14).
                            let verified = att
                                .verified_session()
                                .and_then(|s| s.verified_identity_key())
                                .map(str::to_string);
                            let lease = hub_lease_renewal_due(now, att.last_ping_at_ms)
                                .then(|| verified.clone())
                                .flatten();
                            att.awaiting_pong_since_ms = Some(now);
                            att.last_ping_at_ms = Some(now);
                            // A live socket holding a broadcast room keeps its
                            // registry entry fresh from the heartbeat — by TIME
                            // (0.3.8), never by a count.
                            let mut refresh: Option<String> = None;
                            if att
                                .joined_rooms
                                .iter()
                                .any(|r| r.contains(crate::message_hub::BROADCAST_BOX_MARKER))
                                && registry_refresh_due(now, att.registry_refreshed_at_ms)
                            {
                                att.registry_refreshed_at_ms = Some(now);
                                refresh = verified;
                            }
                            // PERSIST FIRST, REFRESH AFTER (LOW run 12, 2026-09-03):
                            // the registry refresh is an `await` into another DO,
                            // and the client's PONG for this very ping lands
                            // during it. The pong handler clears
                            // `awaiting_pong_since_ms` and persists; if this arm
                            // then wrote its pre-await copy of `att` back, the
                            // pong was erased, the next alarm judged the ping
                            // unanswered and closed a perfectly live socket —
                            // once per refresh (every 8th ping), as run 12's
                            // broadcast subscriber showed ("transport close"
                            // 200 s after each join). Nothing may be written to
                            // the attachment after the await.
                            if let Err(e) = ws.serialize_attachment(&att) {
                                console_log!(
                                    "EngineIoSession: heartbeat attachment persist failed: {e}"
                                );
                            }
                            if let Some(state) = self.inner.borrow_mut().as_mut() {
                                state.awaiting_pong_since_ms = Some(now);
                                // Keep the in-memory copy in step: the next
                                // `to_attachment()` (any persisted mutation,
                                // e.g. the pong) must not clobber these.
                                state.last_ping_at_ms = att.last_ping_at_ms;
                                state.registry_refreshed_at_ms = att.registry_refreshed_at_ms;
                            }
                            if let Some(identity) = refresh {
                                crate::broadcast_registry::register_identity(&self.env, &identity)
                                    .await;
                            }
                            if let Some(identity) = lease {
                                self.renew_hub_lease(&identity, &att.sid).await;
                            }
                        }
                        Err(e) => {
                            console_log!(
                                "EngineIoSession: heartbeat ping send failed ({e}), closing sid={}",
                                att.sid
                            );
                            let _ = ws.close(Some(1000), Some("ping send failed"));
                        }
                    }
                }
            }
        }
        if any_attached {
            self.arm_heartbeat_alarm().await;
        }
        Response::ok("heartbeat")
    }
}

impl EngineIoSession {
    /// Initialise the in-memory state if absent. Sid is taken from
    /// `qp["sid"]` if present, otherwise a fresh uuid is generated and
    /// the caller is expected to fetch a handshake-shape `0{...}` from
    /// `open_handshake_packet`.
    ///
    /// Also tries to rehydrate from a hibernated WebSocket's attachment
    /// first — see `rehydrate_or_init` for the rationale. After a
    /// CF-driven eviction the in-memory `inner` is `None` even though
    /// the WS itself is alive and carries our previously-persisted
    /// state.
    fn ensure_inner(&self, qp: &std::collections::HashMap<String, String>) {
        if self.inner.borrow().is_some() {
            return;
        }
        if self.rehydrate_from_ws_attachment() {
            return;
        }
        let sid = qp.get("sid").cloned().unwrap_or_else(make_session_id);
        *self.inner.borrow_mut() = Some(SessionState::new(sid));
    }

    /// Rehydrate `inner` from any hibernated WebSocket's attachment.
    /// Returns true if a valid attachment was found and `inner` is now
    /// populated.
    ///
    /// **The fix for M10 #61 Bug 1.** Cloudflare aggressively evicts
    /// idle DOs; on wake, `inner` is `None` and every previously-set
    /// field is lost (`connected`, `transport`, `auth`, `joined_rooms`,
    /// `authenticated_emitted`). The hibernatable WebSocket survives
    /// the wake and so does its serialised attachment — that's where
    /// we rebuild from. If multiple sockets are attached (shouldn't
    /// happen on this DO, but be defensive), the first valid one wins;
    /// they'd all carry the same sid + state by construction.
    fn rehydrate_from_ws_attachment(&self) -> bool {
        let sockets = self.state.get_websockets();
        for ws in sockets {
            match ws.deserialize_attachment::<WsAttachment>() {
                Ok(Some(att)) if !att.sid.is_empty() => {
                    *self.inner.borrow_mut() = Some(SessionState::from_attachment(&att));
                    console_log!(
                        "EngineIoSession: rehydrated session sid={} connected={} authenticated={} from WS attachment",
                        att.sid,
                        att.connected,
                        att.auth.is_authenticated()
                    );
                    return true;
                }
                Ok(_) => {
                    // No attachment present yet (pre-upgrade WS, or a
                    // socket attached before this fix shipped). Skip.
                }
                Err(e) => {
                    console_log!("EngineIoSession: rehydrate: deserialize_attachment failed: {e}");
                }
            }
        }
        false
    }

    /// Persist the current `inner` snapshot to every attached
    /// hibernatable WebSocket. Call this after any mutation that
    /// touches `connected`, `transport`, `auth`, `joined_rooms`, or
    /// `authenticated_emitted` — those are the fields that must
    /// survive a hibernation wake (see `WsAttachment` doc comment).
    ///
    /// No-ops cleanly when no WebSocket is attached yet (the polling
    /// transport pre-upgrade has nowhere to persist; that's fine
    /// because the upgrade path re-serialises after attaching).
    fn persist_to_ws_attachment(&self) {
        let snapshot = match self.inner.borrow().as_ref() {
            Some(s) => s.to_attachment(),
            None => return,
        };
        let sockets = self.state.get_websockets();
        for ws in sockets {
            if let Err(e) = ws.serialize_attachment(&snapshot) {
                console_log!("EngineIoSession: persist_to_ws_attachment: serialize failed: {e}");
            }
        }
    }

    /// `GET /__init?sid=...` — explicit hand-off from the Worker on
    /// the very first request to a fresh sid. Returns the Engine.IO
    /// `open` packet body so the Worker can serve it as the handshake
    /// response.
    async fn handle_init(
        &self,
        qp: &std::collections::HashMap<String, String>,
    ) -> Result<Response> {
        let sid = match qp.get("sid") {
            Some(s) if !s.is_empty() => s.clone(),
            _ => return Response::error("missing sid", 400),
        };
        // A delayed Worker warm-up must not reset auth already committed
        // by /internal/auth-round or erase an attached socket's rooms.
        if self.inner.borrow().is_none() {
            *self.inner.borrow_mut() = Some(SessionState::new(sid.clone()));
        }
        let body = open_handshake_packet(&sid).encode();
        polling_text_response(&body, 200)
    }

    /// HTTP polling GET — long-poll for up to `POLLING_LONG_POLL_MS`
    /// for the queue to fill, then drain and return as a polling
    /// batch. Returns immediately if the queue already has content or
    /// the session is closed.
    async fn handle_polling_get(
        &self,
        _qp: &std::collections::HashMap<String, String>,
    ) -> Result<Response> {
        let deadline_ticks = POLLING_LONG_POLL_MS / POLLING_TICK_MS;
        for _ in 0..deadline_ticks {
            {
                let mut guard = self.inner.borrow_mut();
                let state = guard.as_mut().expect("session state");
                if state.closed {
                    return polling_text_response(&EngineIoPacket::Close.encode(), 200);
                }
                // Only return `noop` to close the polling transport
                // once the client has fully committed to WebSocket
                // (transport=WebSocket via the `5` Upgrade packet).
                // During `UpgradePending` the client may still need
                // socket.io packets — CONNECT ack, BRC-103
                // InitialResponse, the deferred `authenticated`
                // follow-up — to land via polling because their WS
                // transport is in "probing" mode and ignores non-
                // `3probe` frames. (M10 #61 Bug 1: returning noop
                // here while a polling-POST-driven response is
                // pending strands the response in the polling queue
                // forever, since the client stops polling when it
                // sees noop.)
                if matches!(state.transport, Transport::WebSocket) && state.queue.is_empty() {
                    return polling_text_response(&EngineIoPacket::Noop.encode(), 200);
                }
                if !state.queue.is_empty() {
                    let pkts = state.drain();
                    return polling_text_response(&encode_polling_batch(&pkts), 200);
                }
            }
            Delay::from(Duration::from_millis(POLLING_TICK_MS)).await;
        }
        // Long-poll deadline elapsed with no traffic — drain (likely
        // empty) and return. Some socket.io-client versions tolerate
        // an empty body; Engine.IO v4 doesn't really specify, but a
        // bare `noop` packet is always safe and keeps the client
        // re-polling.
        let pkts = {
            let mut guard = self.inner.borrow_mut();
            let state = guard.as_mut().expect("session state");
            state.drain()
        };
        let body = if pkts.is_empty() {
            EngineIoPacket::Noop.encode()
        } else {
            encode_polling_batch(&pkts)
        };
        polling_text_response(&body, 200)
    }

    /// HTTP polling POST — decode inbound Engine.IO packets and
    /// dispatch each one. The response body is the literal `"ok"` per
    /// the socket.io reference server.
    async fn handle_polling_post(&self, req: &mut Request) -> Result<Response> {
        // message box #44 (Read A, latent): on THIS path `frame_at_ms` is one
        // DO-wide cell, and `req.text()` and the batch's earlier packets (an
        // `authMessage` and its hub fetch) open the input gate before an attach
        // in the batch reads it, so a WS frame landing meanwhile can overwrite
        // it and understate the attach's `ms`. Not taken today: `lib.rs`
        // (`route_socketio_request`) sends every polling request to the Worker
        // (`socketio_worker`), which never answers an attach and times its own
        // line from the request's arrival there.
        self.frame_at_ms.set(Some(Date::now().as_millis()));
        let body = req.text().await.unwrap_or_default();
        match decode_polling_batch(&body) {
            Ok(pkts) => {
                for pkt in pkts {
                    self.handle_engineio_packet(pkt, None).await;
                }
            }
            Err(e) => {
                console_log!("EngineIoSession: polling POST decode error: {e}");
                return Response::error(format!("bad polling body: {e}"), 400);
            }
        }
        polling_text_response("ok", 200)
    }

    /// One authority for polling and WS auth. Storage input/output gates
    /// serialize the read-modify-write; nonce generation/signature checking
    /// perform no network I/O between the read and the single durable write.
    async fn auth_round(
        &self,
        arg: &Value,
        completed: Option<SessionAuthState>,
    ) -> Result<(AuthOutcome, SessionAuthState, Option<LeftIdentity>)> {
        let key = self.env.secret("SERVER_PRIVATE_KEY")?.to_string();
        let wallet = make_wallet(&key).map_err(Error::RustError)?;
        let mut rounds = self
            .state
            .storage()
            .get::<auth::AuthRoundState>("auth-rounds")
            .await?
            .unwrap_or_else(|| auth::AuthRoundState {
                current: self
                    .inner
                    .borrow()
                    .as_ref()
                    .map(|s| s.auth.clone())
                    .unwrap_or_default(),
                rounds: Vec::new(),
            });
        let before = rounds.current.clone();
        let outcome = if let Some(state) = completed {
            // The protected DO endpoint receives only this Worker's own
            // InitialResponse state, before it enqueues that response.
            if !state.is_authenticated() {
                return Err(Error::RustError("incomplete auth handoff".into()));
            }
            auth::remember_auth_round(&mut rounds.current, &mut rounds.rounds, state);
            AuthOutcome::Quiet
        } else {
            auth::advance_auth_rounds(arg, &mut rounds.current, &mut rounds.rounds, &wallet).await
        };
        self.state.storage().put("auth-rounds", &rounds).await?;
        // The round this message verified on (a signed General alone), kept
        // for the upgrade; one write per round.
        let verified_round = auth::round_verified(&outcome, &rounds.current);
        let mut held = self
            .inner
            .borrow()
            .as_ref()
            .and_then(|s| s.verified_round.clone());
        // A signed message of another identity: the one verified until now
        // leaves this session, and its hub is told (`leave_identity`).
        let moved = verified_round.is_some()
            && before.verified_identity_key() != rounds.current.verified_identity_key();
        if moved && held.is_none() {
            held = self.state.storage().get(VERIFIED_ROUND_KEY).await?;
        }
        let mut left = auth::verified_identity(&before, held.as_deref())
            .filter(|_| moved)
            .map(|identity| LeftIdentity {
                identity: identity.to_string(),
                lane_id: None,
            });
        if verified_round.is_some() && verified_round != held {
            self.state
                .storage()
                .put(VERIFIED_ROUND_KEY, &verified_round)
                .await?;
        }
        if let Some(state) = self.inner.borrow_mut().as_mut() {
            if let Some(lane) = state.take_round(rounds.current.clone(), verified_round) {
                left = Some(LeftIdentity {
                    identity: lane.identity,
                    lane_id: Some(lane.id),
                });
            }
        }
        self.persist_to_ws_attachment();
        Ok((outcome, rounds.current, left))
    }

    /// Drop this session's registration at the hub of an identity it no longer
    /// acts as, and that identity's lane with it, as a close does.
    async fn leave_identity(&self, left: Option<LeftIdentity>) {
        let Some(left) = left else { return };
        let sid = self
            .inner
            .borrow()
            .as_ref()
            .map(|s| s.sid.clone())
            .unwrap_or_default();
        if sid.is_empty() {
            return;
        }
        self.post_registration(&left.identity, &sid, false, left.lane_id.as_deref())
            .await;
    }

    /// WebSocket upgrade. After the handshake we mark the transport as
    /// upgrade-pending; the actual switch to WS-only happens once the
    /// client sends `5` (Engine.IO upgrade packet).
    async fn handle_ws_upgrade(&self, _req: Request) -> Result<Response> {
        let sid = self
            .inner
            .borrow()
            .as_ref()
            .map(|s| s.sid.clone())
            .unwrap_or_default();
        if sid.is_empty() {
            return Response::error("WS upgrade requires existing session sid", 400);
        }

        // #80 / T5: polling auth is committed through a sid DO fetch before
        // its response reaches the client. A single eventually-consistent KV
        // read cannot be an authority: an empty upgrade snapshot wedges every
        // later General. Durable rounds win; KV is only a legacy fallback.
        // A handoff after upgrade updates both memory and the WS attachment.
        let durable = self
            .state
            .storage()
            .get::<auth::AuthRoundState>("auth-rounds")
            .await?;
        let kv_auth = if let Some(rounds) = durable {
            rounds.current
        } else {
            crate::socketio_worker::load_auth_state_public(&self.env, &sid).await
        };
        if kv_auth.is_authenticated() {
            let verified_round = self
                .state
                .storage()
                .get::<String>(VERIFIED_ROUND_KEY)
                .await?;
            if let Some(state) = self.inner.borrow_mut().as_mut() {
                state.take_round(kv_auth, verified_round);
            }
        }

        let pair = WebSocketPair::new()?;
        self.state.accept_web_socket(&pair.server);

        // Don't flip transport yet — we wait for the `2probe` / `5`
        // sequence so polling stays usable until the client commits.
        if let Some(state) = self.inner.borrow_mut().as_mut() {
            state.transport = Transport::UpgradePending;
        }
        // Persist the full session snapshot (sid + transport + auth +
        // ...) onto the new socket so a hibernation between upgrade and
        // first inbound packet can rehydrate the in-memory state — see
        // `WsAttachment` doc / `rehydrate_from_ws_attachment`. We
        // serialise on the just-accepted server socket directly so the
        // attachment is in place before any packet ships over it.
        let snapshot = self
            .inner
            .borrow()
            .as_ref()
            .map(SessionState::to_attachment)
            .unwrap_or_default();
        pair.server.serialize_attachment(&snapshot)?;
        console_log!(
            "TRACE_PHD upgrade.ws_accepted sid={} t={}",
            sid,
            Date::now().as_millis()
        );
        console_log!("EngineIoSession: accepted WS upgrade for sid={sid}");
        Response::from_websocket(pair.client)
    }

    /// Dispatch one inbound Engine.IO packet. `ws_for_response` is
    /// `Some` when called from the WS path (so the response is sent
    /// over the same socket immediately) and `None` when called from
    /// the polling POST path (so the response is enqueued for the
    /// next polling GET to drain).
    async fn handle_engineio_packet(
        &self,
        pkt: EngineIoPacket,
        ws_for_response: Option<&WebSocket>,
    ) {
        match pkt {
            EngineIoPacket::Open(_) => {
                // Server-only packet; ignore from client.
            }
            EngineIoPacket::Close => {
                if let Some(state) = self.inner.borrow_mut().as_mut() {
                    state.closed = true;
                }
                self.unregister_with_message_hub().await;
            }
            EngineIoPacket::Ping(payload) => {
                // `2probe` arrives over the WS during transport upgrade
                // — respond with `3probe` over the SAME socket.
                let pong = EngineIoPacket::Pong(payload);
                self.send_or_enqueue(pong, ws_for_response);
            }
            EngineIoPacket::Pong(_) => {
                self.note_pong(ws_for_response);
            }
            EngineIoPacket::Message(payload) => {
                self.dispatch_socketio(&payload, ws_for_response).await;
            }
            EngineIoPacket::Upgrade => {
                // Client commits to WS. Flip the transport so future
                // polling GETs return `noop` and we drain through the
                // WS only. Persist the new transport into the WS
                // attachment so a hibernation between now and the next
                // packet keeps `send_or_enqueue` on the WS path.
                let sid_log = self
                    .inner
                    .borrow()
                    .as_ref()
                    .map(|s| s.sid.clone())
                    .unwrap_or_else(|| "<empty>".into());
                console_log!(
                    "TRACE_PHD upgrade.commit sid={} t={}",
                    sid_log,
                    Date::now().as_millis()
                );
                if let Some(state) = self.inner.borrow_mut().as_mut() {
                    state.transport = Transport::WebSocket;
                    state.awaiting_pong_since_ms = None;
                    // 0.3.11: the heartbeat's schedule starts HERE — the first
                    // ping is one interval out, and the repair's "overdue"
                    // arithmetic (`heartbeat_repair`) counts from this stamp.
                    state.last_ping_at_ms = Some(Date::now().as_millis());
                }
                self.persist_to_ws_attachment();
                // The server heartbeat starts with the upgrade (Engine.IO v4:
                // the SERVER pings). Without it the client times out at
                // pingInterval + pingTimeout and falls back to polling.
                self.arm_heartbeat_alarm().await;
            }
            EngineIoPacket::Noop => {
                // Server-only; ignore from client.
            }
        }
    }

    /// Dispatch one Socket.IO packet (i.e. the payload of an Engine.IO
    /// `4` message). Phase B surface:
    ///   * CONNECT → CONNECT ack (auth happens AFTER namespace connect,
    ///     just like the TS `AuthSocketServer` reference: `peer` is
    ///     constructed inside the `connection` callback).
    ///   * EVENT `authMessage` → BRC-103 driver in `auth.rs`. On
    ///     successful handshake, follows up with an `authenticated`
    ///     event so unmodified `@bsv/authsocket-client` populates its
    ///     `serverIdentityKey`.
    ///   * EVENT (any other name) → dropped while
    ///     `SessionAuthState::Unauthenticated` (Phase C will route to
    ///     MessageHub once authenticated).
    ///   * DISCONNECT/ACK/CONNECT_ERROR — same as Phase A.
    async fn dispatch_socketio(&self, payload: &str, ws_for_response: Option<&WebSocket>) {
        let pkt = match SocketIoPacket::decode(payload) {
            Ok(p) => p,
            Err(_) => {
                self.undecoded_line("undecoded.socketio", None);
                return;
            }
        };
        match pkt {
            SocketIoPacket::Connect { nsp, .. } => {
                // Only the default namespace is supported. Phase A's
                // no-namespace contract carries through Phase B.
                if nsp != "/" {
                    let err = SocketIoPacket::ConnectError {
                        nsp: nsp.clone(),
                        data: Some(json!({"message": "namespace not supported"})),
                    };
                    self.send_or_enqueue(EngineIoPacket::Message(err.encode()), ws_for_response);
                    return;
                }
                let sock_sid = self
                    .inner
                    .borrow()
                    .as_ref()
                    .map(|s| s.sid.clone())
                    .unwrap_or_default();
                if let Some(state) = self.inner.borrow_mut().as_mut() {
                    state.connected = true;
                }
                // Persist the CONNECT-ack flip — without this, a wake
                // between CONNECT and the first authMessage drops
                // `connected` to its `Option::unwrap_or(false)` default
                // and the EVENT-before-CONNECT guard at
                // `dispatch_socketio::Event` discards the auth packet.
                // (M10 #61 Bug 1, the exact failure mode that drove
                // `MessageBoxClient.initializeConnection` timeouts on
                // the second of two simultaneous clients.)
                self.persist_to_ws_attachment();
                let ack = SocketIoPacket::Connect {
                    nsp: "/".into(),
                    data: Some(json!({"sid": sock_sid})),
                };
                self.send_or_enqueue(EngineIoPacket::Message(ack.encode()), ws_for_response);
            }
            SocketIoPacket::Disconnect { .. } => {
                if let Some(state) = self.inner.borrow_mut().as_mut() {
                    state.closed = true;
                }
                self.unregister_with_message_hub().await;
            }
            SocketIoPacket::Event { nsp, ack_id, data } => {
                // Peek at event name BEFORE the connected gate.
                // `authMessage` is the BRC-103 bootstrap protocol — it MUST
                // be processed even when `connected=false`, otherwise we
                // create a chicken-and-egg: a cold session whose CONNECT
                // packet hasn't been seen yet receives an `authMessage`
                // (clients commonly send these in quick succession over
                // WS) and we drop it, BRC-103 never starts, and
                // `MessageBoxClient.initializeConnection` hits its 5s
                // `authenticationTimeout`. (M10 #61 cold-start race —
                // distinct from Bug 1's hibernation race.)
                let mut iter = data.into_iter();
                let name = match iter.next().and_then(|v| v.as_str().map(String::from)) {
                    Some(n) => n,
                    None => {
                        self.undecoded_line("undecoded.event-name", None);
                        return;
                    }
                };

                if name == "authMessage" {
                    // BRC-103 dispatch — single arg is the AuthMessage
                    // JSON object. Bypasses the connected gate by design
                    // (see comment above).
                    let arg = iter.next().unwrap_or(Value::Null);
                    self.dispatch_auth_message(&arg, &nsp, ack_id, ws_for_response)
                        .await;
                    return;
                }

                // Non-authMessage events still require the session to
                // have been CONNECTed (or to have completed BRC-103 — see
                // is_connected() in this file for the Bug 1 defense).
                if name == crate::session_lane::ATTACH_EVENT {
                    // bsv-low #443 step 4: a socket attaching through the hub
                    // mirror instead of a BRC-103 handshake of its own. Taken
                    // BEFORE the CONNECT guard below: that guard also accepts
                    // an authenticated socket because a wake can rehydrate
                    // `connected=false` (M10 #61), and an attaching socket is
                    // by definition not yet authenticated — we13 (2026-09-14)
                    // dropped every attach here as "before CONNECT". The
                    // attach carries its own proof (the hub's verdict) and is
                    // answered directly, never routed to a namespace.
                    let arg = iter.next().unwrap_or(Value::Null);
                    self.dispatch_session_attach(&arg, &nsp, ws_for_response)
                        .await;
                    return;
                }

                if !self.is_connected() {
                    console_log!(
                        "EngineIoSession: EVENT '{name}' before CONNECT — dropping (auth not started)"
                    );
                    return;
                }

                // bsv-low W-B (D10): THE SESSION LANE. A session-aware
                // client sends every post-handshake event as
                // `sessionMessage {s, n, e, d, m}`: verified by the lane's
                // id, window, counter and MAC (no wallet, no signature),
                // then routed EXACTLY like a verified General. A refusal is
                // said (`sessionRefused {reason}`, a signed General on the
                // reference lane) and the client re-handshakes.
                if name == crate::session_lane::INBOUND_EVENT {
                    let arg = iter.next().unwrap_or(Value::Null);
                    self.dispatch_session_message(&arg, &nsp, ws_for_response)
                        .await;
                    return;
                }

                // Any other non-`authMessage` Socket.IO EVENT is silently
                // dropped. The `@bsv/authsocket-client` (the only
                // supported client) wraps every `socket.emit(...)` in a
                // signed BRC-103 General that ships as
                // `authMessage` — see SocketClientTransport.send. A
                // raw EVENT here therefore means a non-authsocket
                // client that we have no signed channel with; refusing
                // it (whether before or after auth) is the correct
                // posture and matches the TS `AuthSocketServer`
                // reference, which only wires events through its peer
                // listener.
                let _ = (nsp, ack_id);
                console_log!(
                    "EngineIoSession: raw EVENT '{name}' on socket.io surface — dropping (use authMessage)"
                );
            }
            SocketIoPacket::Ack { .. } => {
                // Nothing to acknowledge yet — ignore.
            }
            SocketIoPacket::ConnectError { .. } => {
                // Server-emitted; ignore from client.
            }
        }
    }

    /// BRC-103 inbound — single inbound `authMessage` arg. On success
    /// the session may flip to `Authenticated`, in which case we also
    /// emit an `authenticated` event so the unmodified TypeScript
    /// `@bsv/authsocket-client` populates its `serverIdentityKey`.
    async fn dispatch_auth_message(
        &self,
        arg: &Value,
        nsp: &str,
        ack_id: Option<u64>,
        ws_for_response: Option<&WebSocket>,
    ) {
        // ack_id on an authMessage event is non-standard — the TS
        // reference doesn't ack — but if a client sends one we'll
        // honor the channel by NOT bouncing one back. Suppress the
        // warning.
        let _ = ack_id;

        let server_key = match self.env.secret("SERVER_PRIVATE_KEY") {
            Ok(s) => s.to_string(),
            Err(e) => {
                console_error!("EngineIoSession: SERVER_PRIVATE_KEY not set: {e}");
                return;
            }
        };
        let wallet = match make_wallet(&server_key) {
            Ok(w) => w,
            Err(e) => {
                console_error!("EngineIoSession: make_wallet: {e}");
                return;
            }
        };

        let (outcome, left) = match self.auth_round(arg, None).await {
            Ok((outcome, _, left)) => (outcome, left),
            Err(e) => (
                AuthOutcome::Error(format!("auth authority unavailable: {e}")),
                None,
            ),
        };
        match outcome {
            AuthOutcome::Outbound(msgs) => {
                // Send the InitialResponse back as an authMessage event.
                for out_msg in &msgs {
                    self.emit_auth_message(out_msg, nsp, ws_for_response);
                }
                // If the inbound was an InitialRequest and we replied
                // with an InitialResponse, flip session state to
                // Authenticated. The Phase B `authenticated` General
                // follow-up is DEFERRED until the client's first
                // post-auth General arrives — see the
                // `AuthenticatedGeneral` arm below.
                //
                // Why deferred: the TS `Peer.processInitialResponse` is
                // an async chain that mutates `peerSession.peerIdentityKey`
                // and other fields BEFORE its `await`s resolve. If we
                // emit our `authenticated` General immediately after the
                // InitialResponse, both events land in the client's
                // `socket.io` handler in rapid succession; the second
                // (General) call enters `processGeneralMessage` while
                // the first (InitialResponse) is still mid-flight, so
                // `peerSession.peerIdentityKey` is still `undefined` at
                // verify time and the signature check fails with
                // `counterparty: undefined`. Waiting until the client
                // has sent us a General proves the client's session has
                // fully transitioned to authenticated state.
                if let Some(out) = msgs.first() {
                    if let Ok(new_state) = session_from_initial_response(arg, out) {
                        let identity_key = new_state
                            .verified_identity_key()
                            .map(String::from)
                            .unwrap_or_default();
                        // Persist the verified identity + nonces. If the
                        // DO is evicted before the client's first
                        // post-auth General, we need to be able to
                        // verify that General's signature on wake —
                        // which requires the server_session_nonce we
                        // just minted. Lose this and every signed
                        // General fails verify with a brand-new nonce.
                        self.persist_to_ws_attachment();
                        console_log!(
                            "EngineIoSession: BRC-103 handshake complete for identity={identity_key}; deferring `authenticated` follow-up until client's first General"
                        );
                    }
                }
            }
            AuthOutcome::AuthenticatedGeneral { payload } => {
                // Post-auth General arrived from the client. Decode the
                // wrapped authsocket event (`{eventName, data}`) and
                // route it through the Phase C bridge so the unmodified
                // `@bsv/authsocket-client` can drive joinRoom /
                // leaveRoom / sendMessage exactly the same way it would
                // a TS server. Before any Phase C routing happens, if
                // this is the FIRST post-auth General we've seen, emit
                // the deferred `authenticated` follow-up so the client's
                // `serverIdentityKey` lands. The order matters: Phase B
                // contract is that the `authenticated` event arrives
                // before any other server→client event.
                let (name, data) = auth::decode_event_payload(&payload);
                console_log!(
                    "EngineIoSession: post-auth event '{name}' received from client (verified)"
                );

                // -- 1. (One-time) deferred `authenticated` follow-up --
                let (need_auth_emit, snap_state) = {
                    let mut guard = self.inner.borrow_mut();
                    let s = match guard.as_mut() {
                        Some(s) => s,
                        None => return,
                    };
                    let verified = s.verified_session().cloned();
                    if s.authenticated_emitted {
                        (false, verified)
                    } else {
                        s.authenticated_emitted = true;
                        (true, verified)
                    }
                };
                // Persist the once-only `authenticated_emitted` flag so
                // a wake during this code path doesn't cause us to
                // re-emit the deferred `authenticated` General on the
                // client's NEXT General (which would land out of order
                // and either confuse the upstream MessageBoxClient or
                // duplicate its `authenticationSuccess` handler).
                if need_auth_emit {
                    self.persist_to_ws_attachment();
                }
                let snap_state = match snap_state {
                    Some(s) if s.is_authenticated() => s,
                    _ => return,
                };
                let identity_key = snap_state
                    .verified_identity_key()
                    .map(String::from)
                    .unwrap_or_default();
                self.leave_identity(left).await;

                // M10 #61 Phase D follow-up — short-circuit the
                // auth-handshake event off the MessageHub critical path.
                //
                // The client's `authenticated` post-auth General is on
                // the 5-second auth handshake timeout (see
                // MessageBoxClient.ts line 433-439: `authenticationSuccess`
                // must arrive within 5s of `authenticated` being emitted,
                // or the client throws). The previous flow forwarded
                // `authenticated` to MessageHub (a separate per-identity
                // DO that for fresh identities does not yet exist) and
                // waited for the round-trip, then emitted
                // `authenticationSuccess`. When MessageHub is cold
                // (first touch of this identity's DO) the wake routinely
                // exceeded the 5s budget on prod, manifesting as flaky
                // "WebSocket authentication timed out!" on whichever
                // identity wasn't pre-warmed by an earlier HTTP send to
                // its own MessageHub (most often Bob, who sends-only).
                //
                // MessageHub::dispatch_socketio_event's handler for
                // "authenticated" is trivial — see
                // src/message_hub.rs:1000-1006, it just returns
                // `{eventName:"authenticationSuccess",
                // data:{"status":"success"}}`. Emit that directly here,
                // skipping the cross-DO round-trip entirely.
                //
                // The previously-deferred `authenticated` follow-up
                // General (which existed to populate `serverIdentityKey`
                // on the @bsv/authsocket-client) is also collapsed into
                // the `authenticationSuccess` General — both are signed
                // BRC-103 Generals, and authsocket-client sets
                // `serverIdentityKey = senderKey` on every General it
                // receives (AuthSocketClient.ts:43). One General
                // suffices.
                //
                // `register_with_message_hub` still runs (broadcast
                // fan-out needs the subscriber entry) but is no longer
                // on the latency budget the client measures.
                if name == "authenticated" {
                    // bsv-low W-B (D10): MINT THE SESSION LANE. The handshake
                    // is complete and verified; the offer (id, expiry, salt)
                    // rides this very General, the reference's shape plus one
                    // field a reference client ignores. `K` is derived on
                    // both sides from the salt, the id and the handshake's
                    // own nonces; it never crosses the wire.
                    // Only an EXPLICIT ask mints (`laneAsk` in the payload,
                    // echoed in the offer): the reference client's own
                    // `authenticated` never touches the lane, so a late or
                    // duplicate one can never move the socket's lane under
                    // a session-aware client's feet.
                    let lane_ask = data
                        .get("laneAsk")
                        .and_then(|v| v.as_str())
                        .filter(|a| !a.is_empty() && a.len() <= 64)
                        .map(String::from);
                    let mut data = json!({ "status": "success" });
                    if let Some(ask) = lane_ask {
                        if let Some(offer) =
                            self.mint_session_lane(&snap_state, &identity_key, &ask)
                        {
                            data["session"] = json!(offer);
                        }
                    }
                    let ack = OutboundSocketIoEvent {
                        event_name: "authenticationSuccess".to_string(),
                        data,
                    };
                    self.emit_signed_general(&ack, &snap_state, &wallet, nsp, ws_for_response);
                    console_log!(
                        "TRACE_PHD auth.fastpath_emitted identity={} sid={}",
                        identity_key,
                        self.inner
                            .borrow()
                            .as_ref()
                            .map(|s| s.sid.clone())
                            .unwrap_or_default()
                    );
                    // Intentionally NOT calling register_with_message_hub
                    // here. Awaiting it blocks this WS handler — when
                    // Bob's MessageHub DO is cold (first touch for this
                    // identity), wake latency can exceed 30s and queues
                    // up bob's subsequent joinRoom / sendMessage frames
                    // behind the await, blowing the test's 30s per-step
                    // timeout. Registration is upserted lazily inside
                    // MessageHub::update_socketio_rooms on the next
                    // joinRoom (always emitted by MessageBoxClient before
                    // any sendLiveMessage / listenForLiveMessages), so
                    // skipping the explicit register call is safe.
                    return;
                }

                if need_auth_emit {
                    let payload_auth = encode_event_payload(
                        "authenticated",
                        &json!({"identityKey": identity_key}),
                    );
                    match build_outbound_general(payload_auth, &snap_state, &wallet) {
                        Ok(general) => {
                            self.emit_auth_message(&general, nsp, ws_for_response);
                            console_log!(
                                "EngineIoSession: emitted deferred `authenticated` follow-up for identity={identity_key}"
                            );
                        }
                        Err(e) => {
                            console_error!("EngineIoSession: build_outbound_general failed: {e}");
                        }
                    }

                    // First successful auth — register this sid with
                    // the per-identity MessageHub so we receive
                    // broadcast pushes (HTTP→socket.io fan-out).
                    self.register_with_message_hub(&identity_key).await;
                }

                // -- 2. Phase C event routing -- (joinRoom / leaveRoom /
                // sendMessage / etc.; the `authenticated` fast-path above
                // returned early.)
                let sid = self
                    .inner
                    .borrow()
                    .as_ref()
                    .map(|s| s.sid.clone())
                    .unwrap_or_default();
                let outbound = self
                    .forward_event_to_message_hub(&identity_key, &sid, &name, &data)
                    .await;
                // LOW run 11 (2026-09-03): mirror the hub's room membership into
                // the SESSION's own list — the heartbeat's registry-refresh gate
                // reads it from the attachment — and persist it. See
                // `record_room_membership`.
                let hub_confirmed_join = outbound.iter().any(|ev| ev.event_name == "joinedRoom");
                let rooms_changed = match self.inner.borrow_mut().as_mut() {
                    // The answer is for the identity that asked.
                    Some(s) if s.verified_identity() != Some(identity_key.as_str()) => return,
                    Some(s) => {
                        let changed = record_room_membership(
                            &mut s.joined_rooms,
                            &name,
                            &data,
                            hub_confirmed_join,
                        );
                        // The hub registered the identity at this join: the
                        // registry entry is fresh as of now (0.3.8 time-based
                        // refresh), so the heartbeat re-registers 175 s later,
                        // not on its first tick.
                        if changed && hub_confirmed_join && name == "joinRoom" {
                            s.registry_refreshed_at_ms = Some(Date::now().as_millis());
                        }
                        changed
                    }
                    None => false,
                };
                if rooms_changed {
                    self.persist_to_ws_attachment();
                }
                for ev in outbound {
                    self.emit_signed_general(&ev, &snap_state, &wallet, nsp, ws_for_response);
                }
            }
            AuthOutcome::Quiet => {}
            AuthOutcome::Error(e) => {
                console_log!("EngineIoSession: auth error: {e}");
                if let Some(ws) = ws_for_response {
                    // Close before awaiting hub cleanup: a cold hub must not
                    // leave an unverifiable transport wedged during teardown.
                    let _ = ws.close(Some(1008), Some("authentication failed; reconnect"));
                    self.teardown_ws_transport(ws).await;
                }
            }
        }
    }

    /// Wrap an AuthMessage JSON value as a Socket.IO EVENT and ship it
    /// over the active transport (or enqueue for the next polling
    /// drain). Always emitted on the default namespace — namespaces
    /// other than `/` are not supported.
    /// bsv-low W-B (D10): mint the session lane for this verified socket.
    /// The 64 random bytes (the id and the salt) come from the platform RNG
    /// (`getrandom` → `crypto.getRandomValues` on Workers, the same call the
    /// handshake's own nonce uses). Returns the offer for the handshake's
    /// last General, or `None` when nothing can be minted (no verified
    /// identity, no randomness): the socket then stays on the reference
    /// lane, which is always correct.
    fn mint_lane_pure(
        &self,
        state: &SessionAuthState,
        identity_key: &str,
        ask: &str,
    ) -> Option<(SessionLane, crate::session_lane::SessionOffer)> {
        let SessionAuthState::Authenticated {
            server_session_nonce,
            peer_nonce,
            ..
        } = state
        else {
            return None;
        };
        // No line here: the handshake's mint (`mint_session_lane`) and the
        // attach's line each name a failed mint once (message box #44).
        let mut random = [0u8; 64];
        getrandom::getrandom(&mut random).ok()?;
        let now = Date::now().as_millis();
        Some(SessionLane::mint(
            identity_key,
            peer_nonce,
            server_session_nonce,
            &random,
            now,
            ask,
        ))
    }

    /// The handshake path's mint: the pure mint, then the lane on this socket
    /// and the attachment persisted. The attach path (`dispatch_session_attach`)
    /// uses the same pure mint under its compare-and-set instead.
    fn mint_session_lane(
        &self,
        state: &SessionAuthState,
        identity_key: &str,
        ask: &str,
    ) -> Option<crate::session_lane::SessionOffer> {
        let Some((lane, offer)) = self.mint_lane_pure(state, identity_key, ask) else {
            if matches!(state, SessionAuthState::Authenticated { .. }) {
                console_error!(
                    "EngineIoSession: session lane: no randomness; the reference lane stands"
                );
            }
            return None;
        };
        let sid = {
            let mut guard = self.inner.borrow_mut();
            let s = guard.as_mut()?;
            s.lane = Some(lane);
            s.sid.clone()
        };
        self.persist_to_ws_attachment();
        console_log!(
            "TRACE_SESSION minted sid={} identity={} id={}… expires_at={}",
            sid,
            identity_key,
            &offer.id[..12],
            offer.expires_at_ms
        );
        Some(offer)
    }

    /// message box #44: the line of a frame this DO could not read as an event
    /// (it may have been an attach): the attach's line, `outcome=dropped`, at
    /// warn, timed from the frame's arrival.
    fn undecoded_line(&self, reason: &'static str, sid: Option<&str>) {
        let now = Date::now().as_millis();
        let elapsed = now.saturating_sub(self.frame_at_ms.get().unwrap_or(now));
        let sid = sid.map(str::to_string).unwrap_or_else(|| {
            self.inner
                .borrow()
                .as_ref()
                .map(|s| s.sid.clone())
                .unwrap_or_else(|| "-".into())
        });
        let (_, line) = crate::session_lane::attach_line(
            &crate::session_lane::AttachEnd::Dropped(reason),
            None,
            &sid,
            elapsed,
        );
        console_warn!("{line}");
    }

    /// bsv-low #443 step 4 (2026-09-14): `sessionAttach` — a socket of a tab that
    /// already holds a relay lane (the first socket's BRC-103 handshake, mirrored
    /// by the identity's hub) attaches through that mirror instead of a
    /// handshake of its own: the frame's hub-lane credentials are verified by
    /// the hub exactly like an HTTP-lane call (`ATTACH /socket`, the socket's
    /// nonce as the body; the counter moves, so an attach is not replayable);
    /// on `ok` THIS socket is Authenticated for the identity the HUB answered
    /// (never the frame's claim alone), its own lane is minted (the same
    /// `mint_session_lane`, the attach nonce as the client nonce, a fresh server
    /// nonce), and the ack `sessionAttached {d, m}` is sealed under the HUB
    /// lane's key (a one-shot MAC the client verifies with its hub lane and binds
    /// to its nonce). A refusal is a plain `sessionAttachRefused {reason}`; a hub
    /// that cannot be asked is `hub-unavailable` (the client falls back to the
    /// reference handshake either way). The presence contract is untouched: this
    /// is still its own socket, its close still a departure.
    async fn dispatch_session_attach(
        &self,
        arg: &Value,
        nsp: &str,
        ws_for_response: Option<&WebSocket>,
    ) {
        // message box #44: every exit of the attach is an `AttachEnd`, written
        // here ONCE through `run_attach` (the seam `engineio::attach`, the same
        // code the witness drives), timed from the frame's arrival at this DO.
        let started = self
            .frame_at_ms
            .get()
            .unwrap_or_else(|| Date::now().as_millis());
        let port = DoAttachPort {
            s: self,
            nsp,
            ws: ws_for_response,
        };
        let (_, level, line) = crate::engineio::attach::run_attach(&port, arg, started).await;
        match level {
            LineLevel::Warn => console_warn!("{line}"),
            LineLevel::Info => console_log!("{line}"),
            LineLevel::Debug => console_debug!("{line}"),
        }
    }

    /// bsv-low W-B (D10): a `sessionMessage` from the client. Verified by the
    /// lane (the id, the idle window, the counter, the MAC), then routed
    /// through the SAME hub bridge a verified General takes, the hub's
    /// answers sealed back onto the lane (`sessionEvent`). A refusal is said
    /// on the reference lane as a signed General: the client may hold no
    /// session to verify a MAC with, and its `Peer` still verifies a
    /// signature.
    async fn dispatch_session_message(
        &self,
        arg: &Value,
        nsp: &str,
        ws_for_response: Option<&WebSocket>,
    ) {
        let now = Date::now().as_millis();
        let frame: Option<LaneFrame> = serde_json::from_value(arg.clone()).ok();
        let (verdict, snap_state, sid) = {
            let mut guard = self.inner.borrow_mut();
            let Some(s) = guard.as_mut() else {
                return;
            };
            let verdict = s.lane_verdict(frame.as_ref(), now);
            (verdict, s.auth.clone(), s.sid.clone())
        };
        let identity_key = snap_state
            .verified_identity_key()
            .map(String::from)
            .unwrap_or_default();
        match verdict {
            Err(reason) => {
                console_log!(
                    "TRACE_SESSION refused sid={} identity={} reason={} n={}",
                    sid,
                    identity_key,
                    reason.as_str(),
                    frame.as_ref().map(|f| f.n).unwrap_or(0)
                );
                if snap_state.is_authenticated() {
                    let ev = OutboundSocketIoEvent {
                        event_name: crate::session_lane::REFUSED_EVENT.to_string(),
                        data: json!({ "reason": reason.as_str() }),
                    };
                    self.emit_on_reference_lane(&ev, &snap_state, nsp, ws_for_response);
                }
            }
            Ok((event_name, data_text)) => {
                // The counter and the window moved: PERSIST BEFORE ROUTING,
                // so a hibernation wake during the hub await can never
                // accept this counter again.
                self.persist_to_ws_attachment();
                let data: Value = serde_json::from_str(&data_text).unwrap_or(Value::Null);
                console_log!(
                    "TRACE_SESSION in sid={} identity={} event={}",
                    sid,
                    identity_key,
                    event_name
                );
                let outbound = self
                    .forward_event_to_message_hub(&identity_key, &sid, &event_name, &data)
                    .await;
                // The same membership mirror the General path keeps (LOW run
                // 11): the heartbeat's registry-refresh gate reads it.
                let hub_confirmed_join = outbound.iter().any(|ev| ev.event_name == "joinedRoom");
                let rooms_changed = match self.inner.borrow_mut().as_mut() {
                    // The answer is for the identity that asked.
                    Some(s) if s.verified_identity() != Some(identity_key.as_str()) => return,
                    Some(s) => {
                        let changed = record_room_membership(
                            &mut s.joined_rooms,
                            &event_name,
                            &data,
                            hub_confirmed_join,
                        );
                        if changed && hub_confirmed_join && event_name == "joinRoom" {
                            s.registry_refreshed_at_ms = Some(Date::now().as_millis());
                        }
                        changed
                    }
                    None => false,
                };
                if rooms_changed {
                    self.persist_to_ws_attachment();
                }
                for ev in outbound {
                    if !self.emit_on_session_lane(&ev, nsp, ws_for_response) {
                        // The lane vanished mid-route (a wake without it):
                        // the reference lane still answers.
                        self.emit_on_reference_lane(&ev, &snap_state, nsp, ws_for_response);
                    }
                }
            }
        }
    }

    /// The relay's own identity key, or `None` without its secret.
    fn relay_identity(&self) -> Option<String> {
        let key = self.env.secret("SERVER_PRIVATE_KEY").ok()?.to_string();
        let wallet = make_wallet(&key).ok()?;
        Some(auth::wallet_identity_key(&wallet).ok()?.to_hex())
    }

    /// The reference lane from a path that holds no wallet yet: build it
    /// from the secret and emit a signed General. Best-effort, logged.
    fn emit_on_reference_lane(
        &self,
        ev: &OutboundSocketIoEvent,
        state: &SessionAuthState,
        nsp: &str,
        ws_for_response: Option<&WebSocket>,
    ) {
        let server_key = match self.env.secret("SERVER_PRIVATE_KEY") {
            Ok(s) => s.to_string(),
            Err(e) => {
                console_error!("EngineIoSession: session lane: SERVER_PRIVATE_KEY: {e}");
                return;
            }
        };
        match make_wallet(&server_key) {
            Ok(wallet) => self.emit_signed_general(ev, state, &wallet, nsp, ws_for_response),
            Err(e) => console_error!("EngineIoSession: session lane: make_wallet: {e}"),
        }
    }

    /// bsv-low W-B (D10): emit one outbound event on the session lane when
    /// the lane is live AND active (the client has spoken on it). Returns
    /// false when the caller must fall back to the signed General: no lane,
    /// an idle-expired lane, or a client that never spoke on it (a reference
    /// client would never read a `sessionEvent`).
    fn emit_on_session_lane(
        &self,
        ev: &OutboundSocketIoEvent,
        nsp: &str,
        ws_for_response: Option<&WebSocket>,
    ) -> bool {
        let now = Date::now().as_millis();
        // The same room-suffixed name the reference lane carries
        // (`sendMessage-<roomId>`): the client's listeners key on it.
        let event_name = authsocket_event_name(&ev.event_name, &ev.data);
        let data_text = ev.data.to_string();
        let frame = {
            let mut guard = self.inner.borrow_mut();
            let Some(s) = guard.as_mut() else {
                return false;
            };
            let Some(lane) = s.lane_in_use() else {
                return false;
            };
            if !lane.active || !lane.is_live(now) {
                return false;
            }
            match lane.seal_outbound(&event_name, &data_text, now) {
                Some(f) => f,
                None => return false,
            }
        };
        // The relay's counter moved: persist, so a wake never re-stamps a
        // counter the client already saw.
        self.persist_to_ws_attachment();
        let evt = SocketIoPacket::Event {
            nsp: nsp.to_string(),
            ack_id: None,
            data: vec![
                Value::String(crate::session_lane::OUTBOUND_EVENT.into()),
                serde_json::to_value(&frame).unwrap_or(Value::Null),
            ],
        };
        self.send_or_enqueue(EngineIoPacket::Message(evt.encode()), ws_for_response);
        console_log!("TRACE_SESSION out event={} n={}", event_name, frame.n);
        true
    }

    fn emit_auth_message(&self, value: &Value, nsp: &str, ws_for_response: Option<&WebSocket>) {
        let evt = SocketIoPacket::Event {
            nsp: nsp.to_string(),
            ack_id: None,
            data: vec![Value::String("authMessage".into()), value.clone()],
        };
        self.send_or_enqueue(EngineIoPacket::Message(evt.encode()), ws_for_response);
    }

    /// Encode `ev` (one outbound socket.io event from MessageHub) as a
    /// signed BRC-103 General, wrap as the `authMessage` Socket.IO
    /// event, and ship over the active transport. Mirrors the Phase B
    /// `authenticated` follow-up emit path but for arbitrary post-auth
    /// events (Phase C bridge output).
    fn emit_signed_general(
        &self,
        ev: &OutboundSocketIoEvent,
        state: &SessionAuthState,
        wallet: &bsv_rs::wallet::ProtoWallet,
        nsp: &str,
        ws_for_response: Option<&WebSocket>,
    ) {
        // Transform event name to match TS authsocket / message-box-server
        // convention: `sendMessage` and `sendMessageAck` events get the
        // roomId suffixed onto the event name itself
        // (e.g. `sendMessage-<roomId>`), not just included in the payload.
        // This matches `~/bsv/message-box-server/src/index.ts:208,275` and
        // is what `MessageBoxClient.listenForLiveMessages` subscribes to
        // (`socket.on(\`sendMessage-${roomId}\`)` at MessageBoxClient.ts).
        // Raw WS keeps the flat name + data.roomId form (M9 #43 spec).
        let event_name = authsocket_event_name(&ev.event_name, &ev.data);
        let payload = encode_event_payload(&event_name, &ev.data);
        match build_outbound_general(payload, state, wallet) {
            Ok(general) => self.emit_auth_message(&general, nsp, ws_for_response),
            Err(e) => {
                console_error!(
                    "EngineIoSession: emit_signed_general for '{}' failed: {e}",
                    ev.event_name
                );
            }
        }
    }

    /// Forward a post-auth event from this socket.io session to the
    /// per-identity MessageHub for processing. Returns the list of
    /// outbound events MessageHub wants us to ship back to the client.
    /// On any failure (DO unreachable, JSON parse error, etc.) returns
    /// an empty list and logs — the bridge MUST stay best-effort so a
    /// single failure doesn't take down the channel.
    async fn forward_event_to_message_hub(
        &self,
        identity_key: &str,
        sid: &str,
        event_name: &str,
        data: &Value,
    ) -> Vec<OutboundSocketIoEvent> {
        let namespace = match self.env.durable_object("MESSAGE_HUB") {
            Ok(n) => n,
            Err(e) => {
                console_error!("EngineIoSession: MESSAGE_HUB binding: {e}");
                return Vec::new();
            }
        };
        let stub = match namespace
            .id_from_name(identity_key)
            .and_then(|id| id.get_stub())
        {
            Ok(s) => s,
            Err(e) => {
                console_error!(
                    "EngineIoSession: MESSAGE_HUB stub for identity={identity_key}: {e}"
                );
                return Vec::new();
            }
        };

        // bsv-low W-B (D10): once the client has spoken on the session lane,
        // every forward carries the lane's mirror (id, K, the window) so the
        // identity's hub can verify the HTTP lane: no extra await, the hub
        // writes it only when the window moved past the slack. The lane is
        // the forwarded identity's own, or none rides.
        let session: Option<MirrorUpdate> = self
            .inner
            .borrow()
            .as_ref()
            .filter(|s| s.lane_is_of(identity_key))
            .and_then(|s| s.lane.as_ref())
            .filter(|lane| lane.active)
            .map(MirrorUpdate::from);
        let payload = json!({
            "identityKey": identity_key,
            "sid": sid,
            "eventName": event_name,
            "data": data,
            "session": session,
        })
        .to_string();

        // bsv-low#249 (ack-reliability): the DO→MessageHub forward used to be an
        // UNBOUNDED `stub.fetch_with_request(req).await`. When the target
        // per-identity MessageHub DO was momentarily cold/evicted/relocating, the
        // subrequest stalled past the client's fixed 10 000ms WS-ack timeout — so
        // no `sendMessageAck-<room>` reached the sender, `sendLiveMessage` fell
        // back to HTTP, and a FRESH send (`shuffle_pass #1`) fast-stored via the
        // hop-less HTTP path (the `relay.send ok 10597ms` evidence). Bound each
        // attempt with a `Delay` race + one retry: a stalled first attempt is
        // abandoned in FORWARD_OP_TIMEOUT_MS and a fresh subrequest usually hits a
        // warm instance and acks sub-second (well inside the client's budget). The
        // insert is idempotent on a UNIQUE messageId, so a dropped-but-landed
        // first attempt converges to a duplicate-ack on retry — money-safe, at-
        // least-once, one ack per frame. See `hub_forward` for the full rationale.
        crate::hub_forward::run_forward_with_retry(|attempt_idx| {
            let stub = &stub;
            let payload = payload.clone();
            async move {
                let headers = Headers::new();
                if headers.set("content-type", "application/json").is_err() {
                    return None;
                }
                let mut init = RequestInit::new();
                init.with_method(Method::Post)
                    .with_headers(headers)
                    .with_body(Some(payload.into()));
                let req = match Request::new_with_init(
                    "https://do.local/internal/socketio-event",
                    &init,
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        console_error!("EngineIoSession: request build failed: {e}");
                        return None;
                    }
                };
                let t0 = Date::now().as_millis();
                // Bound the fetch AND the body read together — a slow body drain
                // stalls just as effectively as a slow connect.
                let result = crate::hub_forward::with_do_op_timeout(
                    async {
                        let mut resp = stub.fetch_with_request(req).await?;
                        resp.json::<HubEventResponse>().await
                    },
                    crate::hub_forward::FORWARD_OP_TIMEOUT_MS,
                )
                .await;
                let dt = Date::now().as_millis().saturating_sub(t0);
                match result {
                    Ok(body) => {
                        console_log!(
                            "TRACE_LAT ws.forward attempt={attempt_idx} outcome=ok ms={dt}"
                        );
                        Some(body.outbound)
                    }
                    Err(e) => {
                        // Timeout or fetch/JSON error — retryable. The loop tries a
                        // fresh subrequest; if the bound is exhausted it returns no
                        // events and the client's HTTP fallback is the safety net.
                        console_log!(
                            "TRACE_LAT ws.forward attempt={attempt_idx} outcome=retryable ms={dt} err={e}"
                        );
                        None
                    }
                }
            }
        })
        .await
    }

    /// Register this sid with the per-identity MessageHub so that any
    /// future HTTP→socket.io broadcast (originating from another
    /// identity's `POST /sendMessage`, or this identity's own write
    /// via either transport) is fanned out to this session. Idempotent
    /// — calling it multiple times for the same sid just refreshes the
    /// `registered_at_ms` timestamp.
    async fn register_with_message_hub(&self, identity_key: &str) {
        let sid = self
            .inner
            .borrow()
            .as_ref()
            .map(|s| s.sid.clone())
            .unwrap_or_default();
        if sid.is_empty() || identity_key.is_empty() {
            return;
        }
        self.post_registration(identity_key, &sid, /*register=*/ true, None)
            .await;
    }

    /// Shared teardown for the session's WS transport ending — BOTH
    /// lifecycle ends land here: graceful close (`websocket_close`) and
    /// abrupt error (`websocket_error`, #225). If the DO was hibernated,
    /// rehydrate from the WS attachment first so
    /// `unregister_with_message_hub` can read the identity_key + sid —
    /// otherwise we'd post a no-op unregister and leak the registry
    /// entry on the per-identity MessageHub. Then mark the session
    /// closed and unregister; the hub's unregister handler is what fans
    /// `peerLeft` out to the room peer, stamps the final
    /// `lastseen:<room>`, and clears `present`. Idempotent across a
    /// close+error double-fire: the hub deletes the registry entry on
    /// the first unregister, so the second finds no memberships and
    /// emits nothing.
    async fn teardown_ws_transport(&self, ws: &WebSocket) {
        if self.inner.borrow().is_none() {
            if let Ok(Some(att)) = ws.deserialize_attachment::<WsAttachment>() {
                if !att.sid.is_empty() {
                    *self.inner.borrow_mut() = Some(SessionState::from_attachment(&att));
                }
            }
        }
        if let Some(state) = self.inner.borrow_mut().as_mut() {
            state.closed = true;
        }
        // Drop the registry entry on the per-identity MessageHub so
        // future broadcast fan-outs skip this dead session.
        self.unregister_with_message_hub().await;
    }

    /// Inverse of `register_with_message_hub` — called on close /
    /// disconnect. Drops the entry so the hub stops fanning out to a
    /// torn-down session. Best-effort.
    async fn unregister_with_message_hub(&self) {
        let snapshot = {
            let mut guard = self.inner.borrow_mut();
            let s = match guard.as_mut() {
                Some(s) => s,
                None => return,
            };
            let identity_key = s
                .verified_session()
                .and_then(|a| a.verified_identity_key())
                .map(String::from)
                .unwrap_or_default();
            // bsv-low W-B (D10): the lane dies with its socket. Taken here,
            // once, for both lifecycle ends (the socket.io DISCONNECT packet
            // and the transport teardown); its id rides the unregister so
            // the hub revokes the HTTP mirror in the same call. A session id
            // is never accepted on another socket; a reconnect is a new
            // handshake with a new offer.
            let lane_id = s.lane.take().map(|lane| lane.id);
            (identity_key, s.sid.clone(), lane_id)
        };
        let (identity_key, sid, lane_id) = snapshot;
        if identity_key.is_empty() || sid.is_empty() {
            return;
        }
        self.post_registration(
            &identity_key,
            &sid,
            /*register=*/ false,
            lane_id.as_deref(),
        )
        .await;
    }

    /// Helper: POST to MessageHub `/internal/socketio-(un)register`.
    async fn post_registration(
        &self,
        identity_key: &str,
        sid: &str,
        register: bool,
        revoke_session: Option<&str>,
    ) {
        let endpoint = if register {
            "https://do.local/internal/socketio-register"
        } else {
            "https://do.local/internal/socketio-unregister"
        };
        let mut payload = json!({ "sid": sid });
        if let Some(id) = revoke_session {
            payload["sessionId"] = json!(id);
        }
        let label = if register { "register" } else { "unregister" };
        self.post_to_hub_registry(identity_key, endpoint, payload, label)
            .await;
    }

    /// 0.6.2: renew this sid's lease on its hub's registry entry
    /// (`SOCKETIO_SUB_LEASE_MS`): the register route with `lease: true`, one
    /// read and one write in the hub, no new route.
    async fn renew_hub_lease(&self, identity_key: &str, sid: &str) {
        let payload = json!({ "sid": sid, "lease": true });
        self.post_to_hub_registry(
            identity_key,
            "https://do.local/internal/socketio-register",
            payload,
            "lease",
        )
        .await;
    }

    async fn post_to_hub_registry(
        &self,
        identity_key: &str,
        endpoint: &str,
        payload: Value,
        label: &str,
    ) {
        let namespace = match self.env.durable_object("MESSAGE_HUB") {
            Ok(n) => n,
            Err(e) => {
                console_log!("EngineIoSession: registration: MESSAGE_HUB binding: {e}");
                return;
            }
        };
        let stub = match namespace
            .id_from_name(identity_key)
            .and_then(|id| id.get_stub())
        {
            Ok(s) => s,
            Err(e) => {
                console_log!("EngineIoSession: registration: stub for {identity_key} failed: {e}");
                return;
            }
        };

        let payload = payload.to_string();
        let headers = Headers::new();
        if headers.set("content-type", "application/json").is_err() {
            return;
        }
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(payload.into()));
        let req = match Request::new_with_init(endpoint, &init) {
            Ok(r) => r,
            Err(e) => {
                console_log!("EngineIoSession: registration request build failed: {e}");
                return;
            }
        };
        if let Err(e) = stub.fetch_with_request(req).await {
            console_log!("EngineIoSession: registration ({label}) fetch failed: {e}");
        }
    }

    /// `/internal/socketio-broadcast` — receive a broadcast push from
    /// the per-identity MessageHub and emit it to this session as a
    /// signed `sendMessage` General. The session must have verified the
    /// identity the push is for, the room's owner (`SessionState::serves_room`);
    /// if not, drop the broadcast and return 200 so the hub doesn't keep
    /// retrying. The answer to a push for another identity than the one the
    /// session verified is `PUSH_ANOTHER_IDENTITY`: the hub drops the entry.
    async fn handle_socketio_broadcast(&self, req: &mut Request) -> Result<Response> {
        let t_in = Date::now().as_millis();
        let body: BroadcastBody = match req.json().await {
            Ok(b) => b,
            Err(e) => {
                console_log!("EngineIoSession: broadcast bad JSON: {e}");
                return Response::error(format!("invalid broadcast body: {e}"), 400);
            }
        };
        let sid_for_log = self
            .inner
            .borrow()
            .as_ref()
            .map(|s| s.sid.clone())
            .unwrap_or_else(|| "<empty>".into());
        let transport_for_log = self
            .inner
            .borrow()
            .as_ref()
            .map(|s| match s.transport {
                Transport::Polling => "polling",
                Transport::WebSocket => "websocket",
                Transport::UpgradePending => "upgrade_pending",
            })
            .unwrap_or("none");
        let ws_count = self.state.get_websockets().len();
        console_log!(
            "TRACE_PHD broadcast.engineio.in sid={} room={} msgId={} t={} transport={} ws_attached={}",
            sid_for_log,
            body.room_id,
            body.message_id,
            t_in,
            transport_for_log,
            ws_count
        );

        // Rehydrate from any hibernated WebSocket attachment so we can
        // see the verified `auth` state. Without this, a broadcast that
        // arrives after a hibernation wake (very common — broadcasts are
        // bursty and DOs evict aggressively when idle) would fall into
        // the "no session" branch below and silently drop. The
        // auth-protected fan-out from MessageHub depends on us being
        // able to sign the General; that requires the persisted
        // `SessionAuthState::Authenticated`.
        let was_none_pre_rehydrate = self.inner.borrow().is_none();
        if was_none_pre_rehydrate {
            self.rehydrate_from_ws_attachment();
        }
        let post_rehydrate_transport = self
            .inner
            .borrow()
            .as_ref()
            .map(|s| match s.transport {
                Transport::Polling => "polling",
                Transport::WebSocket => "websocket",
                Transport::UpgradePending => "upgrade_pending",
            })
            .unwrap_or("none");
        let post_rehydrate_sid = self
            .inner
            .borrow()
            .as_ref()
            .map(|s| s.sid.clone())
            .unwrap_or_else(|| "<empty>".into());
        console_log!(
            "TRACE_PHD broadcast.engineio.rehydrated sid={} msgId={} rehydrated={} transport={}",
            post_rehydrate_sid,
            body.message_id,
            was_none_pre_rehydrate,
            post_rehydrate_transport
        );

        // Snapshot auth state for signing. We never hold the borrow
        // across the wallet construction below (which is sync, but the
        // discipline matches the rest of this file).
        let (snap_state, serves) = {
            let guard = self.inner.borrow();
            let s = match guard.as_ref() {
                Some(s) => s,
                None => {
                    return Response::from_json(&json!({ "delivered": 0, "reason": "no session" }));
                }
            };
            (s.verified_session().cloned(), s.serves_room(&body.room_id))
        };
        let Some(snap_state) = snap_state else {
            return Response::from_json(&json!({ "delivered": 0, "reason": "unauthenticated" }));
        };
        if !serves {
            return Response::from_json(
                &json!({ "delivered": 0, "reason": crate::message_hub::PUSH_ANOTHER_IDENTITY }),
            );
        }

        let server_key = match self.env.secret("SERVER_PRIVATE_KEY") {
            Ok(s) => s.to_string(),
            Err(e) => {
                console_error!("EngineIoSession: broadcast: SERVER_PRIVATE_KEY: {e}");
                return Response::from_json(&json!({ "delivered": 0, "reason": "server key" }));
            }
        };
        let wallet = match make_wallet(&server_key) {
            Ok(w) => w,
            Err(e) => {
                console_error!("EngineIoSession: broadcast: make_wallet: {e}");
                return Response::from_json(&json!({ "delivered": 0, "reason": "wallet" }));
            }
        };

        let ev = OutboundSocketIoEvent {
            // #40: the hub names the event (peer-presence fan-out reuses this
            // route with `event:"peerLeft"`); absent = the original
            // `sendMessage` broadcast shape.
            event_name: body.event.as_deref().unwrap_or("sendMessage").to_string(),
            data: json!({
                "roomId": body.room_id,
                "sender": body.sender,
                "messageId": body.message_id,
                "body": body.body,
            }),
        };
        // bsv-low W-B (D10): once the client has spoken on the session lane
        // every delivery rides it (a MAC, no signature); before that, and
        // for a reference client forever, the signed General.
        if !self.emit_on_session_lane(&ev, "/", None) {
            self.emit_signed_general(&ev, &snap_state, &wallet, "/", None);
        }
        // 0.3.8: a delivery is a wake too — repair a lost heartbeat chain on
        // every attached socket (see `ensure_heartbeat`).
        for ws in self.state.get_websockets() {
            self.ensure_heartbeat(&ws).await;
        }
        let t_done = Date::now().as_millis();
        console_log!(
            "TRACE_PHD broadcast.engineio.out sid={} msgId={} t={} dt_ms={}",
            sid_for_log,
            body.message_id,
            t_done,
            t_done.saturating_sub(t_in)
        );
        Response::from_json(&json!({ "delivered": 1 }))
    }

    /// Send `pkt` either directly over `ws` (preferred when present)
    /// or enqueue for the next polling drain. When `ws` is None AND
    /// the session has fully upgraded to `Transport::WebSocket`, fall
    /// back to the hibernated WS so external (non-request-scoped)
    /// emits — i.e. `/internal/socketio-broadcast` — land in real time.
    ///
    /// **Why we exclude `Transport::UpgradePending` from the WS-fallback**
    /// (M10 #61 Bug 1): during the upgrade phase the client has
    /// accepted the new WS but is still polling for socket.io packets
    /// (CONNECT ack, EVENTs). Until the client sends `5` (which flips
    /// us to `Transport::WebSocket`), socket.io-client's WS transport
    /// is in "probing" mode and will discard any non-`3probe` frame.
    /// Sending the polling-POST response over the half-upgraded WS
    /// strands it on a transport the client isn't reading — which is
    /// the precise failure mode behind the dual-`MessageBoxClient`
    /// race when the second client's CONNECT lands after its WS
    /// upgrade has been accepted.
    fn send_or_enqueue(&self, pkt: EngineIoPacket, ws: Option<&WebSocket>) {
        let encoded = pkt.encode();
        if let Some(socket) = ws {
            if let Err(e) = socket.send_with_str(&encoded) {
                console_log!("EngineIoSession: ws send failed ({e}) — enqueueing");
                if let Some(state) = self.inner.borrow_mut().as_mut() {
                    state.enqueue(pkt);
                }
            }
            return;
        }
        let on_websocket = self
            .inner
            .borrow()
            .as_ref()
            .map(|s| matches!(s.transport, Transport::WebSocket))
            .unwrap_or(false);
        if on_websocket {
            let sockets = self.state.get_websockets();
            if !sockets.is_empty() {
                let mut sent_any = false;
                for socket in sockets {
                    if socket.send_with_str(&encoded).is_ok() {
                        sent_any = true;
                    }
                }
                if sent_any {
                    return;
                }
                console_log!(
                    "EngineIoSession: send_or_enqueue: WS transport but every send failed — falling back to polling queue"
                );
            }
        }
        if let Some(state) = self.inner.borrow_mut().as_mut() {
            state.enqueue(pkt);
        }
    }

    fn is_connected(&self) -> bool {
        // M10 #61 Bug 1 (hibernation race): some clients (notably
        // socket.io-client 4 in WS-only mode behind authsocket-client +
        // MessageBoxClient) have an order-of-operations where a wake
        // can arrive with `connected=false` in the rehydrated attachment
        // even after BRC-103 has fully completed earlier in the session
        // lifetime. The client always sent its Socket.IO CONNECT before any
        // EVENT (the protocol orders them), so an Authenticated socket DID
        // connect; the flag is what a wake lost. Two authenticating events
        // reach the DO without passing this guard: `authMessage` (the
        // handshake) and, since 0.3.22 (bsv-low #443 step 4), `sessionAttach`
        // (dispatched before the CONNECT guard for exactly the wake case), so
        // `auth.is_authenticated()` with `connected=false` is a legitimate
        // state, not a contradiction. Passing this guard serves no identity:
        // that is `verified_session`, read where the session acts.
        self.inner
            .borrow()
            .as_ref()
            .map(|s| s.connected || s.auth.is_authenticated())
            .unwrap_or(false)
    }
}

// ============================================================================
// Helpers
// ============================================================================

/// Build the Engine.IO `0` open handshake packet for a fresh sid.
pub fn open_handshake_packet(sid: &str) -> EngineIoPacket {
    let payload = json!({
        "sid": sid,
        "upgrades": ["websocket"],
        "pingInterval": PING_INTERVAL_MS,
        "pingTimeout": PING_TIMEOUT_MS,
        "maxPayload": MAX_PAYLOAD,
    });
    EngineIoPacket::Open(payload.to_string())
}

/// Build a `text/plain` HTTP response with the given body and status.
/// CORS allow-origin is set to `*` because the polling transport is
/// Apply the TS authsocket convention: `sendMessage` and `sendMessageAck`
/// events get `-${roomId}` suffixed onto the event name itself (per
/// `~/bsv/message-box-server/src/index.ts:208,275`). MessageBoxClient
/// subscribes to `sendMessage-${roomId}` as the literal socket.io event
/// name. Without this transform, the broadcast emit is
/// `sendMessage` (flat) and MessageBoxClient's `socket.on` never fires.
///
/// Raw WS clients keep the flat name + data.roomId convention from the
/// M9 #43 spec — that path doesn't go through this function.
fn authsocket_event_name(name: &str, data: &Value) -> String {
    // `peerLeft` (#40) follows the same room-suffixed convention so a
    // client can `socket.on('peerLeft-<roomId>')` alongside its
    // `sendMessage-<roomId>` subscription.
    if matches!(
        name,
        "sendMessage" | "sendMessageAck" | "peerLeft" | "peerJoined" | "presence"
    ) {
        if let Some(room_id) = data.get("roomId").and_then(|v| v.as_str()) {
            return format!("{name}-{room_id}");
        }
    }
    name.to_string()
}

/// commonly hit cross-origin by browsers; the rest of the app sets
/// CORS via its own helper but the DO doesn't have access to that.
fn polling_text_response(body: &str, status: u16) -> Result<Response> {
    public_polling_text_response(body, status)
}

/// Worker-callable variant of `polling_text_response`. Same body shape +
/// headers; exposed so `lib.rs::route_socketio_request` can serve the
/// Engine.IO `0{...}` handshake response directly without round-tripping
/// to the `EngineIoSession` DO (M11 Phase 1).
pub fn public_polling_text_response(body: &str, status: u16) -> Result<Response> {
    let headers = Headers::new();
    headers.set("content-type", "text/plain; charset=UTF-8")?;
    headers.set("access-control-allow-origin", "*")?;
    headers.set("access-control-allow-credentials", "true")?;
    Ok(Response::ok(body)?
        .with_status(status)
        .with_headers(headers))
}

/// Generate a fresh Engine.IO session id. The reference server uses
/// 20 characters of base64-url; we use a uuid v4 hex (32 chars) for
/// simplicity. Clients only require stability + uniqueness.
pub fn make_session_id() -> String {
    let id = uuid::Uuid::new_v4();
    // base64url-encode the raw bytes for a compact ~22-char id that
    // matches the visual style of socket.io's reference sids.
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(id.as_bytes())
}

/// message box #44: the DO's side of the attach seam (`engineio::attach`): the
/// socket's state, the identity's `MESSAGE_HUB`, the platform clock and RNG.
struct DoAttachPort<'a> {
    s: &'a EngineIoSession,
    nsp: &'a str,
    ws: Option<&'a WebSocket>,
}

impl AttachPort for DoAttachPort<'_> {
    fn now_ms(&self) -> u64 {
        Date::now().as_millis()
    }

    fn emit(&self, event: &'static str, data: Value) {
        let evt = SocketIoPacket::Event {
            nsp: self.nsp.to_string(),
            ack_id: None,
            data: vec![Value::String(event.into()), data],
        };
        self.s
            .send_or_enqueue(EngineIoPacket::Message(evt.encode()), self.ws);
    }

    /// One attach per socket (L1), judged and spent in ONE borrow with the
    /// authenticated check, before the hub is asked.
    fn gate(&self) -> AttachGate {
        let mut guard = self.s.inner.borrow_mut();
        match guard.as_mut() {
            None => AttachGate::NoSession,
            Some(s) if s.auth.is_authenticated() => AttachGate::Refuse("already-authenticated"),
            Some(s) if s.attach_attempted => AttachGate::Refuse("attach-exhausted"),
            Some(s) => {
                s.attach_attempted = true;
                AttachGate::Proceed
            }
        }
    }

    fn persist(&self) {
        self.s.persist_to_ws_attachment();
    }

    /// The hub: the identity's own DO, asked with the HTTP-lane verify body,
    /// bounded BELOW the client's attach wait (M1): a slow hub is a fallback.
    /// A fault is named by its kind (the line's cause; the wire says only
    /// `hub-unavailable`, as before).
    async fn ask_hub(
        &self,
        identity: &str,
        verify_body: String,
    ) -> std::result::Result<Value, HubFault> {
        // No session verifies as the relay's own identity, by an attach either.
        match self.s.relay_identity() {
            None => return Err(HubFault::Binding),
            Some(relay) if relay == identity => {
                return Ok(json!({ "ok": false, "reason": LaneRefusal::UnknownSession.as_str() }));
            }
            Some(_) => {}
        }
        let ask = async {
            let Ok(namespace) = self.s.env.durable_object("MESSAGE_HUB") else {
                return Ok(Err(HubFault::Binding));
            };
            let Ok(id) = namespace.id_from_name(identity) else {
                return Ok(Err(HubFault::Binding));
            };
            let Ok(stub) = id.get_stub() else {
                return Ok(Err(HubFault::Binding));
            };
            let request = (|| {
                let hdrs = Headers::new();
                hdrs.set("content-type", "application/json")?;
                let mut init = RequestInit::new();
                init.with_method(Method::Post)
                    .with_headers(hdrs)
                    .with_body(Some(verify_body.into()));
                Request::new_with_init("https://do.local/internal/session-verify", &init)
            })();
            let Ok(r) = request else {
                return Ok(Err(HubFault::Binding));
            };
            let Ok(mut res) = stub.fetch_with_request(r).await else {
                return Ok(Err(HubFault::Fetch));
            };
            let status = res.status_code();
            Ok::<_, Error>(match res.json::<Value>().await {
                Ok(v) => Ok(v),
                Err(_) if !(200..300).contains(&status) => Err(HubFault::Status),
                Err(_) => Err(HubFault::Decode),
            })
        };
        match crate::hub_forward::with_do_op_timeout(
            ask,
            crate::session_lane::ATTACH_HUB_TIMEOUT_MS,
        )
        .await
        {
            Ok(answer) => answer.map(crate::session_lane::proven_verdict),
            Err(_) => Err(HubFault::Timeout),
        }
    }

    fn random32(&self) -> Option<[u8; 32]> {
        let mut random = [0u8; 32];
        getrandom::getrandom(&mut random).ok().map(|()| random)
    }

    fn mint(
        &self,
        state: &SessionAuthState,
        identity: &str,
        ask: &str,
    ) -> Option<(SessionLane, crate::session_lane::SessionOffer)> {
        self.s.mint_lane_pure(state, identity, ask)
    }

    /// Compare-and-set (M2): Authenticated and the lane land in ONE borrow,
    /// or nothing does.
    fn commit(&self, state: SessionAuthState, lane: SessionLane) -> AttachCommit {
        let mut guard = self.s.inner.borrow_mut();
        match guard.as_mut() {
            None => AttachCommit::NoSession,
            Some(s) if s.auth.is_authenticated() => AttachCommit::Lost,
            Some(s) => {
                // The hub verified the attach's keyed proof: this round is
                // verified as a signed General verifies one.
                s.verified_round = state.round().map(String::from);
                s.auth = state;
                s.authenticated_emitted = true;
                s.lane = Some(lane);
                AttachCommit::Won
            }
        }
    }

    fn sid(&self) -> String {
        self.s
            .inner
            .borrow()
            .as_ref()
            .map(|s| s.sid.clone())
            .unwrap_or_else(|| "-".into())
    }

    fn debug(&self, line: &str) {
        console_debug!("{line}");
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_handshake_packet_carries_required_fields() {
        let p = open_handshake_packet("abc");
        let s = p.encode();
        assert!(s.starts_with('0'));
        // Verify all required handshake fields are present and parse.
        let json_str = &s[1..];
        let v: Value = serde_json::from_str(json_str).unwrap();
        assert_eq!(v["sid"], "abc");
        assert_eq!(v["pingInterval"], PING_INTERVAL_MS);
        assert_eq!(v["pingTimeout"], PING_TIMEOUT_MS);
        assert_eq!(v["maxPayload"], MAX_PAYLOAD);
        assert!(v["upgrades"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x == "websocket"));
    }

    #[test]
    fn heartbeat_pings_when_nothing_is_pending_and_closes_only_past_the_timeout() {
        // fresh socket: ping
        assert_eq!(
            heartbeat_on_alarm(1_000_000, None, PING_TIMEOUT_MS),
            HeartbeatAction::Ping
        );
        // a ping answered (cleared) before the next tick: ping again
        assert_eq!(
            heartbeat_on_alarm(1_025_000, None, PING_TIMEOUT_MS),
            HeartbeatAction::Ping
        );
        // unanswered but inside the timeout: keep waiting (ping again, never close early)
        assert_eq!(
            heartbeat_on_alarm(1_019_999, Some(1_000_000), PING_TIMEOUT_MS),
            HeartbeatAction::Ping
        );
        // unanswered past the timeout: close
        assert_eq!(
            heartbeat_on_alarm(1_020_000, Some(1_000_000), PING_TIMEOUT_MS),
            HeartbeatAction::Close
        );
        // the alarm cadence (25 s) is longer than the timeout (20 s) — a
        // compile-time invariant (`HEARTBEAT_CADENCE_JUDGES_AT_NEXT_TICK`):
        // an unanswered ping is ALWAYS judged closed at the very next tick
        assert_eq!(
            heartbeat_on_alarm(
                1_000_000 + PING_INTERVAL_MS,
                Some(1_000_000),
                PING_TIMEOUT_MS
            ),
            HeartbeatAction::Close
        );
        // clock skew backwards never closes
        assert_eq!(
            heartbeat_on_alarm(999_000, Some(1_000_000), PING_TIMEOUT_MS),
            HeartbeatAction::Ping
        );
    }

    #[test]
    fn a_ping_timeout_close_runs_the_departure_teardown_so_the_peer_is_told() {
        // The heartbeat's Close branch is the deterministic dead-client
        // detector; it MUST run the same teardown as a graceful/error close
        // (which notifies the counterparty's hub) — otherwise a killed seat's
        // opponent is never told their peer left except by a poll (owner,
        // 2026-09-03: "if an opponent leaves the table the other person needs
        // to know, and not through a poll"). Guard the wiring at the source
        // (the async DO alarm path is not unit-mountable here).
        let src = include_str!("session.rs");
        let close_arm = src
            .split("HeartbeatAction::Close => {")
            .nth(1)
            .expect("the alarm has a Close branch");
        let body = &close_arm[..close_arm
            .find("HeartbeatAction::Ping")
            .unwrap_or(close_arm.len())];
        assert!(
            body.contains("self.teardown_ws_transport(&ws).await;"),
            "the ping-timeout Close branch must run teardown_ws_transport so peerLeft fires for the counterparty"
        );
    }

    #[test]
    fn an_old_attachment_without_the_heartbeat_field_still_deserializes() {
        let v: WsAttachment = serde_json::from_str(r#"{"sid":"abc","connected":true}"#).unwrap();
        assert_eq!(v.sid, "abc");
        assert!(v.awaiting_pong_since_ms.is_none());
        let s = SessionState::from_attachment(&v);
        assert!(s.awaiting_pong_since_ms.is_none());
        assert!(s.to_attachment().awaiting_pong_since_ms.is_none());
    }

    /// LOW run 10 (2026-09-03): the heartbeat's refresh state must SURVIVE the
    /// round trip every persisted mutation makes — the pong handler rehydrates
    /// `SessionState` from the attachment and writes it back through
    /// `to_attachment()`. A hard reset there meant the registry entry was never
    /// refreshed and a live socket went deaf to every broadcast 30 minutes
    /// after its last join (seat A missed blocks 965143 and 965144 while
    /// answering every ping). 0.3.8 keeps TIMESTAMPS, not a count.
    #[test]
    fn the_heartbeat_timestamps_survive_the_attachment_round_trip() {
        let v: WsAttachment = serde_json::from_str(
            r#"{"sid":"abc","connected":true,"joined_rooms":["02aa-broadcast-low-tip"],"last_ping_at_ms":1000,"registry_refreshed_at_ms":500}"#,
        )
        .unwrap();
        let s = SessionState::from_attachment(&v);
        assert_eq!(s.last_ping_at_ms, Some(1000));
        assert_eq!(s.registry_refreshed_at_ms, Some(500));
        let back = s.to_attachment();
        assert_eq!(
            back.last_ping_at_ms,
            Some(1000),
            "a pong must not reset the last-ping stamp"
        );
        assert_eq!(
            back.registry_refreshed_at_ms,
            Some(500),
            "a pong must not reset the refresh stamp"
        );
        // A fresh session and a 0.3.7 attachment (the old counter field, no stamps) read None.
        assert!(SessionState::new("x".into())
            .to_attachment()
            .registry_refreshed_at_ms
            .is_none());
        let old: WsAttachment =
            serde_json::from_str(r#"{"sid":"abc","pings_since_registry_refresh":5}"#).unwrap();
        assert!(SessionState::from_attachment(&old)
            .registry_refreshed_at_ms
            .is_none());
        assert!(SessionState::from_attachment(&old)
            .last_ping_at_ms
            .is_none());
    }

    /// 0.3.8 (gate): the fault knob is inert without the beta marker, however set.
    #[test]
    fn the_test_knob_is_inert_without_the_beta_marker() {
        assert_eq!(test_knob_n(None, Some("3")), 0);
        assert_eq!(
            test_knob_n(Some("low-relay-beefs"), Some("3")),
            0,
            "prod's bucket: inert"
        );
        assert_eq!(test_knob_n(Some("low-relay-beefs-beta"), Some("3")), 3);
        assert_eq!(test_knob_n(Some("low-relay-beefs-beta"), Some("x")), 0);
        assert_eq!(test_knob_n(Some("low-relay-beefs-beta"), None), 0);
    }

    /// 0.3.8: the refresh is judged by time — due when unknown, due at the
    /// interval, not before.
    #[test]
    fn the_registry_refresh_is_due_by_time_never_by_count() {
        let every = crate::broadcast_registry::REGISTRY_REFRESH_EVERY_MS;
        assert!(
            registry_refresh_due(1_000_000, None),
            "an unknown last refresh is due"
        );
        assert!(!registry_refresh_due(
            1_000_000,
            Some(1_000_000 - every + 1)
        ));
        assert!(registry_refresh_due(1_000_000, Some(1_000_000 - every)));
        assert!(registry_refresh_due(1_000_000, Some(0)));
        assert!(
            !registry_refresh_due(100, Some(1_000)),
            "a clock that went backwards is not due"
        );
    }

    /// 0.3.8: the repair decision — LOW runs 12/13's lost-alarm class. A
    /// pending alarm (even a little late) means nothing to do; a missing or
    /// long-lost one is repaired for the remainder of the interval, or with a
    /// ping now once the interval has passed.
    #[test]
    fn heartbeat_repair_covers_the_lost_alarm_class() {
        let now = 10_000_000u64;
        // pending, on time / slightly late → armed
        assert_eq!(
            heartbeat_repair(now, Some(now - 1_000), Some(now + 24_000)),
            HeartbeatRepair::Armed
        );
        // a ping 30 s old is OVERDUE (0.3.10) → ping now even with a barely-late row
        assert_eq!(
            heartbeat_repair(now, Some(now - 30_000), Some(now - ALARM_LATE_GRACE_MS)),
            HeartbeatRepair::PingNow
        );
        assert_eq!(
            heartbeat_repair(now, Some(now - 20_000), Some(now - ALARM_LATE_GRACE_MS)),
            HeartbeatRepair::Armed
        );
        // an alarm long past due is lost as surely as none
        assert_eq!(
            heartbeat_repair(now, Some(now - 60_000), Some(now - ALARM_LATE_GRACE_MS - 1)),
            HeartbeatRepair::PingNow
        );
        assert_eq!(
            heartbeat_repair(now, Some(now - 5_000), Some(now - ALARM_LATE_GRACE_MS - 1)),
            HeartbeatRepair::ArmIn(PING_INTERVAL_MS - 5_000)
        );
        // none pending, last ping 5 s ago → arm for the remaining 20 s
        assert_eq!(
            heartbeat_repair(now, Some(now - 5_000), None),
            HeartbeatRepair::ArmIn(PING_INTERVAL_MS - 5_000)
        );
        // none pending, interval passed → ping now (the run-13 socket at +33 s)
        assert_eq!(
            heartbeat_repair(now, Some(now - 33_000), None),
            HeartbeatRepair::PingNow
        );
        assert_eq!(
            heartbeat_repair(now, Some(now - PING_INTERVAL_MS), None),
            HeartbeatRepair::PingNow
        );
        // no ping ever recorded (a 0.3.7 attachment) → ping now
        assert_eq!(heartbeat_repair(now, None, None), HeartbeatRepair::PingNow);
        // 0.3.11: a FRESH socket (no ping yet, first alarm pending) is armed, not repaired
        assert_eq!(
            heartbeat_repair(now, None, Some(now + 24_000)),
            HeartbeatRepair::Armed
        );
        // LOW run 14 (0.3.10): the platform's loss LEAVES THE ROW — the nudge
        // lands 33 s after the last ping with the alarm row 8 s past due →
        // ping now, whatever the row says (0.3.8's 10 s grace read Armed here)
        assert_eq!(
            heartbeat_repair(now, Some(now - 33_000), Some(now - 8_000)),
            HeartbeatRepair::PingNow
        );
        // a future alarm with an overdue ping is a drifted chain → ping now
        assert_eq!(
            heartbeat_repair(now, Some(now - 30_000), Some(now + 10_000)),
            HeartbeatRepair::PingNow
        );
        // just inside the overdue grace, row 1 s late → armed (the runtime's jitter)
        assert_eq!(
            heartbeat_repair(now, Some(now - 26_000), Some(now - 1_000)),
            HeartbeatRepair::Armed
        );
        // exactly at the overdue grace → ping now
        assert_eq!(
            heartbeat_repair(
                now,
                Some(now - (PING_INTERVAL_MS + PING_OVERDUE_GRACE_MS)),
                Some(now - 1_000)
            ),
            HeartbeatRepair::PingNow
        );
        // the nudge (interval + 8 s) is past the overdue grace, before the 45 s cliff
        const { assert!(8_000 > PING_OVERDUE_GRACE_MS) };
        // the repair's ping-now lands before the client's 45 s cliff when the
        // client nudges at interval + 8 s: 33 s < 45 s
        const { assert!(PING_INTERVAL_MS + 8_000 < PING_INTERVAL_MS + PING_TIMEOUT_MS) };
    }

    /// 0.3.8 source pins: the alarm arms FIRST (before the socket loop and
    /// any await), and every inbound frame repairs before it is dispatched.
    #[test]
    fn the_alarm_arms_first_and_every_inbound_frame_repairs_the_heartbeat() {
        let src = include_str!("session.rs");
        let a = src
            .find("async fn alarm(&self) -> Result<Response> {")
            .expect("the alarm handler");
        let body = &src[a..a + src[a..]
            .find("Response::ok(\"heartbeat\")")
            .expect("the alarm's end")];
        let first_arm = body
            .find("self.arm_heartbeat_alarm().await;")
            .expect("an arm in the alarm");
        let loop_start = body.find("for ws in sockets {").expect("the socket loop");
        assert!(
            first_arm < loop_start,
            "the alarm must arm BEFORE the socket loop (and its awaits)"
        );
        assert!(
            body.matches("self.arm_heartbeat_alarm().await;").count() >= 2,
            "and re-arm after the work"
        );
        let m = src
            .find("async fn websocket_message(")
            .expect("the ws message handler");
        let mbody = &src[m..m + src[m..]
            .find("async fn websocket_close(")
            .expect("the next handler")];
        let repair = mbody
            .find("self.ensure_heartbeat(&ws).await;")
            .expect("the repair call");
        let dispatch = mbody
            .find("self.handle_engineio_packet(pkt, Some(&ws)).await;")
            .expect("the dispatch");
        assert!(repair < dispatch, "repair BEFORE dispatch");
        // the broadcast delivery path repairs too
        let b = src
            .find("async fn handle_socketio_broadcast(")
            .expect("the broadcast handler");
        let bbody = &src[b..b + src[b..].find("\n    }\n").expect("its end")];
        assert!(
            bbody.contains("self.ensure_heartbeat(&ws).await;"),
            "a delivery repairs the heartbeat"
        );
        // 0.3.26 (bsv-low #495): a fetch repairs too (the polling transport and
        // the Worker→DO paths were the one wake that did not)
        let f = src
            .find("async fn fetch(&self, mut req: Request) -> Result<Response> {")
            .expect("the fetch handler");
        let fbody = &src[f..f
            + src[f + 10..]
                .find("\n    async fn ")
                .expect("the next method")
            + 10];
        assert!(
            fbody.contains("self.ensure_heartbeat(&ws).await;"),
            "a fetch repairs the heartbeat on every attached socket"
        );
        // and the idle disarm re-reads the census after its delete
        let d = src
            .find("async fn disarm_heartbeat_if_idle(&self) {")
            .expect("the idle disarm");
        let dbody = &src[d..d + src[d + 10..].find("\n    fn ").expect("the next fn") + 10];
        let del = dbody.find("delete_alarm()").expect("the delete");
        let rearm = dbody
            .find("self.arm_heartbeat_alarm().await;")
            .expect("the re-arm after the delete");
        assert!(
            del < rearm,
            "the census is re-read AFTER the delete and a live socket re-arms"
        );
    }

    /// LOW run 11 (2026-09-03): the alarm's refresh gate reads the SESSION's
    /// `joined_rooms`, which nothing ever wrote — 228 heartbeat alarms, zero
    /// registry refreshes. The membership is recorded from the routed
    /// joinRoom/leaveRoom events (join only once the hub confirmed it), and it
    /// rides the attachment like every other persisted field.
    #[test]
    fn room_membership_is_recorded_in_the_session_and_survives_the_attachment() {
        let mut rooms: Vec<String> = Vec::new();
        let room = serde_json::json!("02aa-broadcast-low-tip");
        // A join the hub refused (wrong owner) records nothing.
        assert!(!record_room_membership(
            &mut rooms, "joinRoom", &room, false
        ));
        assert!(rooms.is_empty());
        // A confirmed join records once; a repeat is a no-op.
        assert!(record_room_membership(&mut rooms, "joinRoom", &room, true));
        assert!(!record_room_membership(&mut rooms, "joinRoom", &room, true));
        assert_eq!(rooms, vec!["02aa-broadcast-low-tip".to_string()]);
        // Non-string data / other events never touch the list.
        assert!(!record_room_membership(
            &mut rooms,
            "joinRoom",
            &serde_json::json!(7),
            true
        ));
        assert!(!record_room_membership(
            &mut rooms,
            "sendMessage",
            &room,
            true
        ));
        // The recorded room is exactly what the alarm's gate looks for…
        assert!(rooms
            .iter()
            .any(|r| r.contains(crate::message_hub::BROADCAST_BOX_MARKER)));
        // …and it survives the attachment round trip.
        let mut s = SessionState::new("abc".into());
        s.joined_rooms = rooms.clone();
        assert_eq!(
            SessionState::from_attachment(&s.to_attachment()).joined_rooms,
            rooms
        );
        // Leaving removes it; leaving twice is a no-op.
        assert!(record_room_membership(
            &mut rooms,
            "leaveRoom",
            &room,
            false
        ));
        assert!(!record_room_membership(
            &mut rooms,
            "leaveRoom",
            &room,
            false
        ));
        assert!(rooms.is_empty());
    }

    /// LOW run 12 (2026-09-03): the alarm's Ping arm must persist the
    /// attachment BEFORE its registry-refresh `await`. The pong for this ping
    /// lands during that await and persists its own clear; a write of the
    /// pre-await copy afterwards erased the pong, and the next alarm closed a
    /// live socket ("ping timeout") once per refresh. Source pin, like the
    /// teardown pin above.
    #[test]
    fn the_ping_arm_persists_the_attachment_before_the_refresh_await() {
        // Whitespace-stripped before matching: rustfmt reflowed the `.await`
        // onto its own line once (0.3.20's fmt residue) and this pin read
        // RED for a formatter, not a defect.
        let src = strip_ws(include_str!("session.rs"));
        let start = src.find("HeartbeatAction::Ping=>{").expect("the Ping arm");
        let end = src[start..]
            .find("Err(e)=>{")
            .expect("the Ping arm's send-failed branch")
            + start;
        let arm = &src[start..end];
        let persist = arm
            .find("ws.serialize_attachment(&att)")
            .expect("the arm persists the attachment");
        let refresh = arm
            .find("register_identity(&self.env,&identity).await")
            .expect("the arm refreshes the registry");
        assert!(
            persist < refresh,
            "persist BEFORE the refresh await — nothing may be written to the attachment after it"
        );
        assert_eq!(
            arm.matches("ws.serialize_attachment(&att)").count(),
            1,
            "exactly one persist in the arm"
        );
        let after = &arm[refresh..];
        assert!(
            !after.contains("serialize_attachment"),
            "no attachment write after the await"
        );
        assert!(
            !after.contains("borrow_mut()"),
            "no in-memory write after the await either"
        );
    }

    /// The routing block must record membership AFTER the hub answered (its
    /// `joinedRoom` is the confirmation) and persist it — a source pin, like
    /// the alarm's teardown pin above.
    #[test]
    fn the_event_routing_records_room_membership_and_persists_it() {
        // Whitespace-stripped (see the Ping pin above).
        let src = strip_ws(include_str!("session.rs"));
        let start = src
            .find("//--2.PhaseCeventrouting--")
            .expect("the routing block");
        let end = src[start..]
            .find("AuthOutcome::Quiet")
            .expect("the routing block ends")
            + start;
        let block = &src[start..end];
        assert!(block.contains("forward_event_to_message_hub("));
        assert!(block
            .contains("record_room_membership(&muts.joined_rooms,&name,&data,hub_confirmed_join"));
        assert!(block.contains("self.persist_to_ws_attachment();"));
        assert!(
            block.find("forward_event_to_message_hub(").unwrap()
                < block.find("record_room_membership(").unwrap(),
            "membership is recorded from the hub's answer, never ahead of it"
        );
    }

    #[test]
    fn make_session_id_is_unique_and_url_safe() {
        let a = make_session_id();
        let b = make_session_id();
        assert_ne!(a, b);
        // base64url alphabet: A-Z, a-z, 0-9, '-', '_'.
        assert!(a
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert!(!a.is_empty());
    }

    #[test]
    fn authsocket_event_name_suffixes_presence_events() {
        // P2 (2026-09-02): arrival + the join-time snapshot ride the same
        // room-suffixed convention as peerLeft.
        for name in ["peerJoined", "presence"] {
            assert_eq!(
                authsocket_event_name(name, &json!({ "roomId": "03aa-low_game_1" })),
                format!("{name}-03aa-low_game_1")
            );
        }
    }

    #[test]
    fn authsocket_event_name_suffixes_peer_left() {
        // #40: peerLeft follows the room-suffixed convention so clients can
        // socket.on('peerLeft-<roomId>') like their sendMessage subscription.
        let data = serde_json::json!({"roomId": "02aa-low_game_x"});
        assert_eq!(
            authsocket_event_name("peerLeft", &data),
            "peerLeft-02aa-low_game_x"
        );
        // no roomId → flat name (defensive)
        assert_eq!(
            authsocket_event_name("peerLeft", &serde_json::json!({})),
            "peerLeft"
        );
    }

    #[test]
    fn broadcast_body_event_defaults_to_none() {
        // Absent `event` = the original sendMessage broadcast shape — the
        // hub's existing pushes stay wire-compatible.
        let raw = r#"{"roomId":"r","sender":"s","messageId":"m","body":{}}"#;
        let b: BroadcastBody = serde_json::from_str(raw).unwrap();
        assert!(b.event.is_none());
        let raw2 = r#"{"roomId":"r","sender":"s","messageId":"m","body":{},"event":"peerLeft"}"#;
        let b2: BroadcastBody = serde_json::from_str(raw2).unwrap();
        assert_eq!(b2.event.as_deref(), Some("peerLeft"));
    }
    /// Source pins compare the file with every whitespace removed, so a
    /// formatter can never make one read RED (or GREEN) by itself.
    fn strip_ws(s: &str) -> String {
        s.chars().filter(|c| !c.is_whitespace()).collect()
    }

    // ---- bsv-low W-B (D10): the session lane's host wiring ----------------

    /// A `sessionMessage` is a post-handshake frame: it sits BEHIND the
    /// connected gate (an unauthenticated socket cannot reach the lane) and
    /// AHEAD of the raw-event drop (it is the one non-authMessage EVENT the
    /// relay answers), and the arm returns after dispatch.
    #[test]
    fn the_session_message_arm_sits_behind_the_connected_gate_and_ahead_of_the_drop() {
        let src = strip_ws(include_str!("session.rs"));
        let start = src
            .find("SocketIoPacket::Event{nsp,ack_id,data}=>{")
            .expect("the EVENT arm");
        let end = src[start..]
            .find("SocketIoPacket::Ack{..}=>{")
            .expect("the EVENT arm ends")
            + start;
        let arm = &src[start..end];
        let gate = arm
            .find("if!self.is_connected(){")
            .expect("the connected gate");
        let lane = arm
            .find("ifname==crate::session_lane::INBOUND_EVENT{")
            .expect("the session arm");
        let drop = arm
            .find("rawEVENT'{name}'onsocket.iosurface")
            .expect("the raw-event drop");
        assert!(gate < lane, "the lane is behind the connected gate");
        assert!(lane < drop, "the lane is ahead of the drop");
        let lane_arm = &arm[lane..drop];
        assert!(
            lane_arm.contains("self.dispatch_session_message(&arg,&nsp,ws_for_response).await;")
        );
        assert!(
            lane_arm.contains("return;"),
            "the arm returns after dispatch"
        );
    }

    /// The lane is minted exactly where the handshake completes (the
    /// `authenticated` fast path) and the offer rides `authenticationSuccess`
    /// as ONE extra field a reference client ignores; the mint precedes the
    /// emit (the offer is in the data that is signed).
    #[test]
    fn the_lane_is_minted_at_the_handshake_end_and_offered_in_authentication_success() {
        let src = strip_ws(include_str!("session.rs"));
        let start = src
            .find("ifname==\"authenticated\"{")
            .expect("the fast path");
        let end = src[start..]
            .find("TRACE_PHDauth.fastpath_emitted")
            .expect("the fast path's log line")
            + start;
        let block = &src[start..end];
        let ask = block
            .find("letlane_ask=data.get(\"laneAsk\")")
            .expect("the explicit ask is read off the client's payload");
        let mint = block
            .find("ifletSome(ask)=lane_ask{ifletSome(offer)=self.mint_session_lane(&snap_state,&identity_key,&ask)")
            .expect("the mint, only under an ask");
        assert!(ask < mint);
        let offered = block
            .find("data[\"session\"]=json!(offer);")
            .expect("the offer in the data");
        let emit = block
            .find("self.emit_signed_general(&ack,&snap_state,&wallet,nsp,ws_for_response);")
            .expect("the emit");
        assert!(
            mint < offered && offered < emit,
            "mint, offer, then the signed emit"
        );
        assert!(
            block.contains("\"status\":\"success\""),
            "the reference's own field stays"
        );
    }

    /// A hub delivery rides the lane when the lane is active; the signed
    /// General is the FALLBACK inside the lane's refusal, never a second copy.
    #[test]
    fn a_delivery_rides_the_lane_when_active_else_the_signed_general_once() {
        let src = strip_ws(include_str!("session.rs"));
        let start = src
            .find("asyncfnhandle_socketio_broadcast(")
            .expect("the broadcast handler");
        let end = src[start..]
            .find("self.ensure_heartbeat(&ws).await;")
            .expect("the heartbeat repair after the delivery")
            + start;
        let body = &src[start..end];
        assert!(body.contains(
            "if!self.emit_on_session_lane(&ev,\"/\",None){self.emit_signed_general(&ev,&snap_state,&wallet,\"/\",None);}"
        ));
        assert_eq!(
            body.matches("self.emit_signed_general(&ev,").count(),
            1,
            "the General is emitted exactly once, inside the fallback"
        );
    }

    /// `sessionEvent` goes out only on a lane the client has SPOKEN on
    /// (`active`) and that is still live; anything else falls back to the
    /// reference lane (a reference client never reads a `sessionEvent`).
    #[test]
    fn a_lane_that_never_spoke_or_has_expired_never_receives_a_session_event() {
        let src = strip_ws(include_str!("session.rs"));
        let body = {
            let start = src.find("fnemit_on_session_lane(").expect("the lane emit");
            let end = src[start..].find("fnemit_auth_message(").expect("its end") + start;
            &src[start..end]
        };
        let guard = body
            .find("if!lane.active||!lane.is_live(now){returnfalse;}")
            .expect("the active + live guard");
        let seal = body.find("lane.seal_outbound(").expect("the seal");
        assert!(guard < seal, "guarded before sealing");
        let persist = body
            .find("self.persist_to_ws_attachment();")
            .expect("the persist");
        let send = body.find("self.send_or_enqueue(").expect("the send");
        assert!(
            seal < persist && persist < send,
            "seal, persist the moved counter, then send"
        );
        assert!(body.contains("crate::session_lane::OUTBOUND_EVENT"));
    }

    /// A verified frame's counter is PERSISTED before the hub await (a wake
    /// mid-route can never accept the same counter again); a refusal is
    /// said on the reference lane as `sessionRefused` and routes nothing.
    #[test]
    fn a_verified_frame_persists_before_routing_and_a_refusal_rides_the_reference_lane() {
        let src = strip_ws(include_str!("session.rs"));
        let body = {
            let start = src
                .find("asyncfndispatch_session_message(")
                .expect("the dispatch");
            let end = src[start..]
                .find("fnemit_on_reference_lane(")
                .expect("its end")
                + start;
            &src[start..end]
        };
        let err_arm = body.find("Err(reason)=>{").expect("the refusal arm");
        let ok_arm = body
            .find("Ok((event_name,data_text))=>{")
            .expect("the verified arm");
        let refusal = &body[err_arm..ok_arm];
        assert!(refusal.contains("crate::session_lane::REFUSED_EVENT"));
        assert!(
            refusal.contains("self.emit_on_reference_lane(&ev,&snap_state,nsp,ws_for_response);")
        );
        assert!(
            !refusal.contains("forward_event_to_message_hub("),
            "a refusal routes nothing"
        );
        let verified = &body[ok_arm..];
        let persist = verified
            .find("self.persist_to_ws_attachment();")
            .expect("the persist");
        let route = verified
            .find("self.forward_event_to_message_hub(")
            .expect("the route");
        assert!(
            persist < route,
            "the moved counter is persisted BEFORE the hub await"
        );
        assert!(
            verified.contains("record_room_membership("),
            "the membership mirror, like the General path"
        );
        assert!(verified.contains("self.emit_on_session_lane(&ev,nsp,ws_for_response)"));
    }

    /// The lane dies with its socket: BOTH lifecycle ends (the DISCONNECT
    /// packet and the transport teardown) reach `unregister_with_message_hub`,
    /// which takes the lane out of the state and sends its id so the hub
    /// revokes the HTTP mirror in the same call. A session id is never
    /// accepted on a later socket (a reconnect is a new handshake).
    #[test]
    fn the_lane_dies_with_its_socket_and_its_hub_mirror_is_revoked() {
        let src = strip_ws(include_str!("session.rs"));
        let teardown = {
            let start = src.find("asyncfnteardown_ws_transport(").expect("teardown");
            let end = src[start..]
                .find("asyncfnunregister_with_message_hub(")
                .expect("its end")
                + start;
            &src[start..end]
        };
        assert!(teardown.contains("state.closed=true;"));
        assert!(teardown.contains("self.unregister_with_message_hub().await;"));
        let disconnect = {
            let start = src
                .find("SocketIoPacket::Disconnect{..}=>{")
                .expect("the DISCONNECT arm");
            let end = src[start..]
                .find("SocketIoPacket::Event{")
                .expect("its end")
                + start;
            &src[start..end]
        };
        assert!(disconnect.contains("self.unregister_with_message_hub().await;"));
        let unregister = {
            let start = src
                .find("asyncfnunregister_with_message_hub(")
                .expect("unregister");
            let end = src[start..]
                .find("asyncfnpost_registration(")
                .expect("its end")
                + start;
            &src[start..end]
        };
        let taken = unregister
            .find("letlane_id=s.lane.take().map(|lane|lane.id);")
            .expect("the lane is taken");
        let sent = unregister
            .find("self.post_registration(&identity_key,&sid,/*register=*/false,lane_id.as_deref()")
            .expect("its id rides the unregister");
        assert!(taken < sent);
        let post = {
            let start = src
                .find("asyncfnpost_registration(")
                .expect("post_registration");
            let end = src[start..]
                .find("stub.fetch_with_request(req).await")
                .expect("its end")
                + start;
            &src[start..end]
        };
        assert!(
            post.contains("payload[\"sessionId\"]=json!(id);"),
            "the hub revokes by id"
        );
    }

    /// Every forward to the hub carries the lane's mirror once the client
    /// has spoken on it (the HTTP lane verifies there), and never before
    /// (a reference client's lane is offered, not used).
    #[test]
    fn a_forward_carries_the_mirror_only_for_an_active_lane() {
        let src = strip_ws(include_str!("session.rs"));
        let body = {
            let start = src
                .find("asyncfnforward_event_to_message_hub(")
                .expect("the forward");
            let end = src[start..]
                .find("run_forward_with_retry(")
                .expect("its end")
                + start;
            &src[start..end]
        };
        let filtered = body
            .find(
                ".and_then(|s|s.lane.as_ref()).filter(|lane|lane.active).map(MirrorUpdate::from);",
            )
            .expect("the mirror is taken from an ACTIVE lane only");
        let carried = body
            .find("\"session\":session,")
            .expect("the payload carries it");
        assert!(filtered < carried);
    }

    /// The attachment carries the lane through hibernation byte-for-byte,
    /// stays under the platform's 2 KB cap with a full room list, and an
    /// attachment written before the lane existed still reads (no lane).
    #[test]
    fn the_attachment_with_a_lane_and_rooms_stays_under_the_cap_and_round_trips() {
        let identity = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let mut s = SessionState::new("K7bqvE3nJm2xPz9L".to_string());
        s.transport = Transport::WebSocket;
        s.connected = true;
        s.auth = SessionAuthState::Authenticated {
            server_session_nonce: "c2VydmVyLW5vbmNlLWJhc2U2NC1zZXJ2ZXItbm9uY2U=".into(),
            peer_nonce: "Y2xpZW50LW5vbmNlLWJhc2U2NC1jbGllbnQtbm9uY2U=".into(),
            peer_identity_key: identity.into(),
        };
        for room in [
            "low_events",
            "low_game_0123456789abcdef0123456789abcdef",
            "low_lobby",
            "broadcast-low_pots_beta",
        ] {
            s.joined_rooms.push(format!("{identity}-{room}"));
        }
        s.authenticated_emitted = true;
        s.awaiting_pong_since_ms = Some(1_757_000_000_000);
        s.last_ping_at_ms = Some(1_757_000_000_000);
        s.registry_refreshed_at_ms = Some(1_757_000_000_000);
        let random = [0x5au8; 64];
        let (mut lane, _offer) = SessionLane::mint(
            identity,
            "Y2xpZW50LW5vbmNlLWJhc2U2NC1jbGllbnQtbm9uY2U=",
            "c2VydmVyLW5vbmNlLWJhc2U2NC1zZXJ2ZXItbm9uY2U=",
            &random,
            1_757_000_000_000,
            "a1b2c3d4e5f60718",
        );
        lane.last_in = 1_000_000;
        lane.next_out = 1_000_000;
        lane.active = true;
        s.lane = Some(lane.clone());

        let att = s.to_attachment();
        let json = serde_json::to_string(&att).unwrap();
        assert!(
            json.len() < 2048,
            "the attachment must stay under the 2 KB cap; it is {} bytes",
            json.len()
        );
        let back: WsAttachment = serde_json::from_str(&json).unwrap();
        let s2 = SessionState::from_attachment(&back);
        assert_eq!(
            s2.lane,
            Some(lane),
            "the lane rides the attachment byte-for-byte"
        );
        assert_eq!(s2.joined_rooms, s.joined_rooms);

        // An attachment from before the lane existed (0.3.20 and earlier).
        let mut old: serde_json::Value = serde_json::from_str(&json).unwrap();
        old.as_object_mut().unwrap().remove("lane");
        let old_att: WsAttachment = serde_json::from_value(old).unwrap();
        assert!(SessionState::from_attachment(&old_att).lane.is_none());
    }
}

#[cfg(test)]
mod attach_structure_tests {
    /// bsv-low #443 step 4: the socket attach — dispatched after CONNECT beside
    /// the lane events; the hub is asked BEFORE the socket is Authenticated; the
    /// identity is the HUB's answer (a frame naming another is refused); the ack
    /// is sealed under the hub key and never carries the key; the socket lane is
    /// minted by the SAME `mint_session_lane` as the handshake path.
    #[test]
    fn the_attach_asks_the_hub_first_and_mints_for_the_hub_s_identity_without_leaking_the_key() {
        // message box #44: the exchange is `engineio::attach::attach_exchange`
        // (the seam the witness drives); the DO's side is `DoAttachPort`.
        let src = include_str!("session.rs");
        let exchange = include_str!("attach.rs");
        let exchange = &exchange[exchange
            .find("pub(crate) async fn attach_exchange<")
            .unwrap()..];
        let exchange = &exchange[..exchange.find("#[cfg(test)]").unwrap()];
        let port = &src[src.find("impl AttachPort for DoAttachPort<'_> {").unwrap()..];
        let port = &port[..port.find("\n}\n").unwrap()];
        let gate = exchange
            .find("match p.gate() {")
            .expect("one attach per socket (L1)");
        let verify = exchange.find("p.ask_hub(").expect("the hub's verify");
        let bind = exchange
            .find("identity != frame.identity")
            .expect("the identity binding");
        let mint = exchange
            .find("p.mint(&state, &identity, &frame.nonce)")
            .expect("the shared pure mint");
        let cas = exchange
            .find("match p.commit(state, lane) {")
            .expect("the compare-and-set (M2)");
        assert!(
            gate < verify && verify < bind && bind < mint && mint < cas,
            "gate → hub → bind → pure mint → compare-and-set"
        );
        assert!(port
            .contains("Some(s) if s.attach_attempted => AttachGate::Refuse(\"attach-exhausted\")"));
        assert!(port.contains("https://do.local/internal/session-verify"));
        let commit = &port[port.find("fn commit(").unwrap()..];
        let lost = commit
            .find("Some(s) if s.auth.is_authenticated() => AttachCommit::Lost,")
            .expect("the compare-and-set refuses an authenticated socket");
        let authed = commit.find("s.auth = state;").expect("Authenticated set");
        let lane_set = commit.find("s.lane = Some(lane);").expect("the lane set");
        assert!(
            lost < authed && authed < lane_set,
            "authenticated + lane in one borrow"
        );
        assert!(
            port.contains("crate::session_lane::ATTACH_HUB_TIMEOUT_MS"),
            "the hub ask is bounded below the client's attach wait (M1)"
        );
        assert!(
            !port.contains("FORWARD_OP_TIMEOUT_MS"),
            "never the forward's 3 s bound"
        );
        let src_code = &src[..src.find("#[cfg(test)]").unwrap()];
        assert_eq!(
            src_code.matches(".mint_lane_pure(").count(),
            2,
            "the handshake's mint_session_lane and the attach share the ONE pure mint"
        );
        assert!(
            exchange.contains("attach_ack_mac(&hub_key, &d)"),
            "the ack is sealed under the hub key"
        );
        let ack = &exchange[exchange
            .find("crate::session_lane::ATTACHED_EVENT,")
            .unwrap()..];
        assert!(
            !ack[..ack.find("AttachEnd::Answered").unwrap()].contains("hub_key"),
            "the key never rides the ack"
        );
        let dispatch = &src[src
            .find("if name == crate::session_lane::ATTACH_EVENT {")
            .unwrap()..];
        let dispatch_pos = src
            .find("if name == crate::session_lane::ATTACH_EVENT {")
            .unwrap();
        let auth_message = src.find("if name == \"authMessage\" {").unwrap();
        let connected_guard = src.find("EVENT '{name}' before CONNECT").unwrap();
        assert!(
            auth_message < dispatch_pos && dispatch_pos < connected_guard,
            "dispatched after the authMessage branch and BEFORE the CONNECT guard (a wake rehydrates connected=false; an attaching socket is not yet authenticated)"
        );
        assert!(dispatch.contains("dispatch_session_attach(&arg, &nsp, ws_for_response)"));
    }
}

/// THE RULE (0.8.14): a session acts as an identity, and is served as one, only
/// once a signed message of that identity's key has verified on it. The state is
/// driven through the relay's own handshake (`auth::advance_auth_rounds`) and
/// `SessionState`; the DO's handlers, which no host test can mount, are read at
/// their source for the one gate they share, `verified_session`.
#[cfg(test)]
mod verified_session_tests {
    use super::*;
    use crate::engineio::auth::{
        advance_auth_rounds, round_verified, wallet_identity_key, AuthRoundState,
    };
    use bsv_rs::auth::types::{AuthMessage, MessageType};
    use bsv_rs::wallet::ProtoWallet;

    const NOW: u64 = 1_757_000_000_000;

    fn wallet(byte: &str) -> ProtoWallet {
        make_wallet(&byte.repeat(32)).unwrap()
    }

    fn identity(wallet: &ProtoWallet) -> String {
        wallet_identity_key(wallet).unwrap().to_hex()
    }

    /// One auth message through the relay's rounds and onto the session, as
    /// `EngineIoSession::auth_round` takes it.
    async fn take(
        s: &mut SessionState,
        rounds: &mut AuthRoundState,
        msg: &Value,
        server: &ProtoWallet,
    ) -> AuthOutcome {
        let outcome =
            advance_auth_rounds(msg, &mut rounds.current, &mut rounds.rounds, server).await;
        let verified = round_verified(&outcome, &rounds.current);
        s.take_round(rounds.current.clone(), verified);
        outcome
    }

    fn initial(client: &ProtoWallet, nonce: &str) -> Value {
        let mut msg = AuthMessage::new(
            MessageType::InitialRequest,
            wallet_identity_key(client).unwrap(),
        );
        msg.initial_nonce = Some(nonce.to_string());
        serde_json::to_value(msg).unwrap()
    }

    /// The client's signed General on the round `selected`.
    fn general(selected: &SessionAuthState, client: &ProtoWallet, server: &ProtoWallet) -> Value {
        let SessionAuthState::Authenticated {
            server_session_nonce,
            peer_nonce,
            ..
        } = selected.clone()
        else {
            panic!("a handshake round");
        };
        let peer = SessionAuthState::Authenticated {
            server_session_nonce: peer_nonce,
            peer_nonce: server_session_nonce,
            peer_identity_key: identity(server),
        };
        build_outbound_general(encode_event_payload("joinRoom", &json!("r")), &peer, client)
            .unwrap()
    }

    fn served_as(s: &SessionState) -> Option<String> {
        s.verified_session()
            .and_then(|a| a.verified_identity_key())
            .map(str::to_string)
    }

    fn code() -> &'static str {
        let src = include_str!("session.rs");
        &src[..src.find("#[cfg(test)]").unwrap()]
    }

    /// The text of the fn starting at `head`, to the brace that closes it.
    fn body(head: &str) -> &'static str {
        let src = code();
        let at = src
            .find(head)
            .unwrap_or_else(|| panic!("`{head}` is absent"));
        let rest = &src[at..];
        &rest[..rest.find("\n    }\n").unwrap_or(rest.len())]
    }

    #[tokio::test]
    async fn a_session_that_has_verified_no_signed_message_is_served_as_nobody() {
        let (server, client) = (wallet("11"), wallet("22"));
        let mut s = SessionState::new("sid".into());
        let mut rounds = AuthRoundState::default();
        assert_eq!(served_as(&s), None);

        let outcome = take(&mut s, &mut rounds, &initial(&client, "n1"), &server).await;
        assert!(matches!(outcome, AuthOutcome::Outbound(_)));
        assert!(s.auth.is_authenticated(), "the round is selected");
        assert_eq!(served_as(&s), None, "after the first message");
        let att = s.to_attachment();
        assert!(att.verified_session().is_none(), "the heartbeat reads none");
        assert_eq!(served_as(&SessionState::from_attachment(&att)), None);

        let signed = general(&rounds.current, &client, &server);
        let mut altered = signed.clone();
        altered["payload"] = json!([0]);
        let outcome = take(&mut s, &mut rounds, &altered, &server).await;
        assert!(matches!(outcome, AuthOutcome::Error(_)));
        assert_eq!(served_as(&s), None, "after a signature that is not valid");

        let outcome = take(&mut s, &mut rounds, &signed, &server).await;
        assert!(matches!(outcome, AuthOutcome::AuthenticatedGeneral { .. }));
        assert_eq!(served_as(&s), Some(identity(&client)), "once one verified");

        // Kept through a wake: the attachment, by its JSON, carries it.
        let json = serde_json::to_string(&s.to_attachment()).unwrap();
        let att: WsAttachment = serde_json::from_str(&json).unwrap();
        assert!(att.verified_session().is_some());
        assert_eq!(
            served_as(&SessionState::from_attachment(&att)),
            Some(identity(&client))
        );
        // An attachment that names no verified round serves nobody.
        let mut without: Value = serde_json::from_str(&json).unwrap();
        without.as_object_mut().unwrap().remove("verified_round");
        let att: WsAttachment = serde_json::from_value(without).unwrap();
        assert_eq!(served_as(&SessionState::from_attachment(&att)), None);
    }

    /// The upgrade in the middle of a session: the selected round and the round
    /// the signed message verified on are both durable, and the socket's DO
    /// takes both, in a fresh instance as in the same one.
    #[tokio::test]
    async fn an_upgrade_keeps_what_a_signed_message_verified_on_polling() {
        let (server, client) = (wallet("11"), wallet("22"));
        let mut polling = SessionState::new("sid".into());
        let mut rounds = AuthRoundState::default();
        take(&mut polling, &mut rounds, &initial(&client, "n1"), &server).await;
        let mut upgraded = SessionState::new("sid".into());
        upgraded.take_round(rounds.current.clone(), polling.verified_round.clone());
        assert!(upgraded.connected);
        assert_eq!(served_as(&upgraded), None);

        let signed = general(&rounds.current, &client, &server);
        take(&mut polling, &mut rounds, &signed, &server).await;
        let mut upgraded = SessionState::new("sid".into());
        upgraded.take_round(rounds.current.clone(), polling.verified_round.clone());
        assert_eq!(served_as(&upgraded), Some(identity(&client)));

        // A further handshake message leaves the verified round selected.
        take(&mut polling, &mut rounds, &initial(&client, "n2"), &server).await;
        assert_eq!(served_as(&polling), Some(identity(&client)));

        let round = body("async fn auth_round(");
        assert!(round.contains("auth::round_verified(&outcome, &rounds.current)"));
        assert!(round.contains(".put(VERIFIED_ROUND_KEY, &verified_round)"));
        let upgrade = body("async fn handle_ws_upgrade(");
        assert!(upgrade.contains(".get::<String>(VERIFIED_ROUND_KEY)"));
        assert!(upgrade.contains("state.take_round(kv_auth, verified_round);"));
        assert_eq!(
            code().matches(".auth = ").count(),
            2,
            "a round is selected in `take_round` and by a proven attach alone"
        );
    }

    #[test]
    fn on_websocket_a_live_message_is_sent_to_a_verified_session_alone() {
        let push = body("async fn handle_socketio_broadcast(");
        let gate = push
            .find("s.verified_session().cloned()")
            .expect("the verified session");
        let nobody = push
            .find("\"reason\": \"unauthenticated\"")
            .expect("nothing is delivered to any other");
        let sent = push.find("self.emit_on_session_lane(").expect("the push");
        assert!(gate < nobody && nobody < sent);
        // A session is registered for live messages in the signed General's arm.
        assert_eq!(code().matches("self.register_with_message_hub(").count(), 1);
        let auth = body("async fn dispatch_auth_message(");
        let arm = auth
            .find("AuthOutcome::AuthenticatedGeneral { payload } => {")
            .expect("the signed General's arm");
        let gate = auth
            .find("s.verified_session().cloned()")
            .expect("the verified session");
        let registered = auth
            .find("self.register_with_message_hub(&identity_key)")
            .expect("the registration");
        assert!(arm < gate && gate < registered);
    }

    /// A send on the session lane is the verified identity's: the lane takes a
    /// frame for the session a signed message verified, and for no other.
    #[tokio::test]
    async fn on_websocket_a_message_is_sent_as_the_verified_identity_alone() {
        let (server, client, other) = (wallet("11"), wallet("22"), wallet("33"));
        let mut s = SessionState::new("sid".into());
        let mut rounds = AuthRoundState::default();
        take(&mut s, &mut rounds, &initial(&client, "n1"), &server).await;
        let (lane, _) = SessionLane::mint(&identity(&client), "c", "s", &[7u8; 64], NOW, "ask");
        s.lane = Some(lane.clone());
        // The client's side of the lane seals with the same key and names it.
        let mut peer = lane.clone();
        let mut frame = peer.seal_outbound("sendMessage", "{}", NOW).unwrap();
        frame.s = Some(lane.id.clone());

        assert_eq!(
            s.lane_verdict(Some(&frame), NOW),
            Err(LaneRefusal::UnknownSession),
            "no signed message has verified"
        );
        assert_eq!(s.lane, Some(lane.clone()), "the lane has not moved");
        assert_eq!(s.lane_verdict(None, NOW), Err(LaneRefusal::Malformed));

        let signed = general(&rounds.current, &client, &server);
        take(&mut s, &mut rounds, &signed, &server).await;
        let verified = s.auth.clone();

        let mut another = AuthRoundState::default();
        let msg = initial(&other, "n2");
        advance_auth_rounds(&msg, &mut another.current, &mut another.rounds, &server).await;
        s.take_round(another.current, None);
        assert_eq!(served_as(&s), None, "verified on its own round alone");
        assert_eq!(
            s.lane_verdict(Some(&frame), NOW),
            Err(LaneRefusal::UnknownSession)
        );

        s.take_round(verified, None);
        assert_eq!(
            s.lane_verdict(Some(&frame), NOW),
            Ok(("sendMessage".to_string(), "{}".to_string()))
        );
        assert!(body("async fn dispatch_session_message(")
            .contains("s.lane_verdict(frame.as_ref(), now)"));
    }

    /// The hub charges the budget and applies a permission in the send it is
    /// forwarded: the two forwards are the signed General's and the lane's.
    #[test]
    fn on_websocket_a_budget_and_a_permission_are_used_for_the_verified_identity_alone() {
        assert_eq!(
            code().matches("/internal/socketio-event\"").count(),
            1,
            "one way to the hub's events"
        );
        assert_eq!(
            code()
                .matches(".forward_event_to_message_hub(&identity_key")
                .count(),
            2
        );
        for (head, gate) in [
            (
                "async fn dispatch_auth_message(",
                "s.verified_session().cloned()",
            ),
            (
                "async fn dispatch_session_message(",
                "s.lane_verdict(frame.as_ref(), now)",
            ),
        ] {
            let b = body(head);
            let gate = b.find(gate).unwrap_or_else(|| panic!("{head} {gate}"));
            let forward = b
                .find(".forward_event_to_message_hub(&identity_key")
                .unwrap_or_else(|| panic!("{head} the forward"));
            assert!(gate < forward, "{head}");
        }
    }

    /// A join is an event like a send; the other three ways presence and the
    /// registries hear of a session read the verified session too.
    #[test]
    fn on_websocket_presence_is_told_for_a_verified_session_alone() {
        let left = body("async fn unregister_with_message_hub(");
        let gate = left.find(".verified_session()").expect("the verified one");
        let told = left.find("self.post_registration(").expect("the departure");
        assert!(gate < told);
        assert!(!left.contains(".auth"), "no other reading of the session");

        let beat = body("async fn alarm(");
        let gate = beat.find(".verified_session()").expect("the verified one");
        let registry = beat.find("register_identity(").expect("the registry");
        let lease = beat.find("self.renew_hub_lease(").expect("the lease");
        assert!(gate < registry && gate < lease);
        assert!(
            !beat.contains("att.auth"),
            "no other reading of the session"
        );
    }

    /// The attach's keyed proof, judged by the identity's hub, verifies its
    /// round in the step that selects it.
    #[test]
    fn a_proven_attach_verifies_its_own_round() {
        let commit = body("fn commit(&self, state: SessionAuthState");
        let verified = commit
            .find("s.verified_round = state.round().map(String::from);")
            .expect("the round verified");
        let selected = commit.find("s.auth = state;").expect("the round selected");
        assert!(verified < selected);
    }

    fn room(identity: &str) -> String {
        format!("{identity}-inbox")
    }

    /// `client` verifies on the session: its handshake, then a signed message.
    async fn verify(
        s: &mut SessionState,
        rounds: &mut AuthRoundState,
        client: &ProtoWallet,
        nonce: &str,
        server: &ProtoWallet,
    ) {
        take(s, rounds, &initial(client, nonce), server).await;
        let round = rounds.rounds.last().unwrap().clone();
        let signed = general(&round, client, server);
        let outcome = take(s, rounds, &signed, server).await;
        assert!(matches!(outcome, AuthOutcome::AuthenticatedGeneral { .. }));
        assert_eq!(served_as(s), Some(identity(client)));
    }

    #[tokio::test]
    async fn a_live_message_reaches_a_session_as_the_identity_it_verified() {
        let (server, a, b) = (wallet("11"), wallet("22"), wallet("33"));
        let (id_a, id_b) = (identity(&a), identity(&b));
        let mut s = SessionState::new("sid".into());
        let mut rounds = AuthRoundState::default();
        take(&mut s, &mut rounds, &initial(&a, "n1"), &server).await;
        assert!(!s.serves_room(&room(&id_a)), "nothing has verified");

        verify(&mut s, &mut rounds, &a, "n2", &server).await;
        assert!(s.serves_room(&room(&id_a)));
        assert!(!s.serves_room(&room(&id_b)), "another identity's hub");
        assert!(!s.serves_room("inbox"), "a room that names no identity");
        let woken = SessionState::from_attachment(&s.to_attachment());
        assert!(woken.serves_room(&room(&id_a)) && !woken.serves_room(&room(&id_b)));

        let mut other = SessionState::new("sid2".into());
        let mut rounds = AuthRoundState::default();
        verify(&mut other, &mut rounds, &b, "n3", &server).await;
        assert!(other.serves_room(&room(&id_b)));

        // The push reads the answer before anything is sent.
        let push = body("async fn handle_socketio_broadcast(");
        let asked = push.find("s.serves_room(&body.room_id)").unwrap();
        let refused = push.find("PUSH_ANOTHER_IDENTITY }").unwrap();
        let sent = push.find("self.emit_on_session_lane(").unwrap();
        assert!(asked < refused && refused < sent);
    }

    #[tokio::test]
    async fn no_session_verifies_as_the_relay_s_own_identity() {
        let (server, client) = (wallet("11"), wallet("22"));
        let mut s = SessionState::new("sid".into());
        let mut rounds = AuthRoundState::default();
        let outcome = take(&mut s, &mut rounds, &initial(&server, "n1"), &server).await;
        assert!(matches!(outcome, AuthOutcome::Error(_)), "{outcome:?}");
        assert!(rounds.rounds.is_empty() && !s.auth.is_authenticated());

        // On a round that names the relay, a message the relay signed is no
        // caller's proof.
        let named = SessionAuthState::Authenticated {
            server_session_nonce: "server-nonce".into(),
            peer_nonce: "peer-nonce".into(),
            peer_identity_key: identity(&server),
        };
        let signed = general(&named, &server, &server);
        let outcome = take(&mut s, &mut rounds, &signed, &server).await;
        assert!(matches!(outcome, AuthOutcome::Error(_)), "no such round");
        rounds.current = named.clone();
        rounds.rounds.push(named);
        let outcome = take(&mut s, &mut rounds, &signed, &server).await;
        assert!(matches!(outcome, AuthOutcome::Error(_)), "{outcome:?}");
        assert_eq!(served_as(&s), None);

        // Any other key verifies as before.
        let mut s = SessionState::new("sid".into());
        let mut rounds = AuthRoundState::default();
        verify(&mut s, &mut rounds, &client, "n2", &server).await;

        // The attach asks the same before it asks a hub.
        let ask = body("async fn ask_hub(");
        let relay = ask.find("Some(relay) if relay == identity").unwrap();
        assert!(relay < ask.find("namespace.id_from_name(identity)").unwrap());
    }

    #[tokio::test]
    async fn a_lane_and_a_room_are_held_by_the_identity_the_session_verified() {
        let (server, a, b) = (wallet("11"), wallet("22"), wallet("33"));
        let (id_a, id_b) = (identity(&a), identity(&b));
        let mut s = SessionState::new("sid".into());
        let mut rounds = AuthRoundState::default();
        verify(&mut s, &mut rounds, &a, "n1", &server).await;
        let (mut lane, _) = SessionLane::mint(&id_a, "c", "s", &[7u8; 64], NOW, "ask");
        lane.active = true;
        let mut frame = lane
            .clone()
            .seal_outbound("sendMessage", "{}", NOW)
            .unwrap();
        frame.s = Some(lane.id.clone());
        s.lane = Some(lane.clone());
        s.joined_rooms = vec![room(&id_a)];
        s.registry_refreshed_at_ms = Some(NOW);
        assert!(s.lane_is_of(&id_a) && !s.lane_is_of(&id_b));

        // The same identity's next round keeps what is its own.
        verify(&mut s, &mut rounds, &a, "n2", &server).await;
        assert_eq!(s.lane, Some(lane.clone()));
        assert_eq!(s.joined_rooms, vec![room(&id_a)]);
        assert_eq!(s.registry_refreshed_at_ms, Some(NOW));

        // The session names another identity, which has verified nothing: no
        // lane is in use and no push is served.
        let mut named = SessionState::from_attachment(&s.to_attachment());
        let mut another = AuthRoundState::default();
        let msg = initial(&b, "n3");
        advance_auth_rounds(&msg, &mut another.current, &mut another.rounds, &server).await;
        named.take_round(another.current, None);
        assert!(named.lane_in_use().is_none() && !named.lane_is_of(&id_a));
        assert!(!named.serves_room(&room(&id_a)) && !named.serves_room(&room(&id_b)));

        // It verifies: the earlier identity's lane and rooms are cleared.
        verify(&mut s, &mut rounds, &b, "n4", &server).await;
        assert_eq!(s.lane, None);
        assert!(s.joined_rooms.is_empty());
        assert_eq!(s.registry_refreshed_at_ms, None);
        assert!(s.serves_room(&room(&id_b)) && !s.serves_room(&room(&id_a)));

        // A lane is used under its own identity alone, wherever it is held.
        s.lane = Some(lane.clone());
        assert!(s.lane_in_use().is_none());
        assert!(!s.lane_is_of(&id_a) && !s.lane_is_of(&id_b));
        assert_eq!(
            s.lane_verdict(Some(&frame), NOW),
            Err(LaneRefusal::UnknownSession)
        );
        assert_eq!(s.lane, Some(lane.clone()), "the lane has not moved");

        // The first identity verifies again: it is served again, and a lane
        // minted for it is in use.
        verify(&mut s, &mut rounds, &a, "n5", &server).await;
        assert!(s.serves_room(&room(&id_a)) && !s.serves_room(&room(&id_b)));
        assert_eq!(s.lane, None, "no lane held for another was kept");
        s.lane = Some(lane);
        assert!(s.lane_verdict(Some(&frame), NOW).is_ok());

        assert!(body("fn emit_on_session_lane(").contains("s.lane_in_use()"));
        assert!(body("async fn forward_event_to_message_hub(")
            .contains(".filter(|s| s.lane_is_of(identity_key))"));
        assert_eq!(
            code().matches("self.leave_identity(left).await;").count(),
            2
        );
    }

    /// A lane stored with the session is used where this code minted it. One
    /// of an earlier form is not the session's after a wake, whoever verifies;
    /// the lane minted next serves.
    #[tokio::test]
    async fn a_session_s_stored_lane_of_an_earlier_form_is_dropped() {
        let (server, client) = (wallet("11"), wallet("22"));
        let id = identity(&client);
        let mut s = SessionState::new("sid".into());
        let mut rounds = AuthRoundState::default();
        verify(&mut s, &mut rounds, &client, "n1", &server).await;
        let (mut lane, _) = SessionLane::mint(&id, "c", "s", &[7u8; 64], NOW, "ask");
        lane.active = true;
        let mut frame = lane
            .clone()
            .seal_outbound("sendMessage", "{}", NOW)
            .unwrap();
        frame.s = Some(lane.id.clone());
        s.lane = Some(lane.clone());
        let stored = serde_json::to_value(s.to_attachment()).unwrap();

        let current: WsAttachment = serde_json::from_value(stored.clone()).unwrap();
        let mut woken = SessionState::from_attachment(&current);
        assert!(woken.lane_is_of(&id));
        assert!(woken.lane_verdict(Some(&frame), NOW).is_ok());

        let mut earlier = stored;
        earlier["lane"]
            .as_object_mut()
            .unwrap()
            .remove("generation")
            .expect("the field is stored");
        let earlier: WsAttachment = serde_json::from_value(earlier).unwrap();
        let mut woken = SessionState::from_attachment(&earlier);
        assert_eq!(woken.lane, None);
        verify(&mut woken, &mut rounds, &client, "n2", &server).await;
        assert!(!woken.lane_is_of(&id));
        assert_eq!(
            woken.lane_verdict(Some(&frame), NOW),
            Err(LaneRefusal::UnknownSession)
        );
        woken.lane = Some(lane);
        assert!(woken.lane_verdict(Some(&frame), NOW).is_ok());
    }
}
