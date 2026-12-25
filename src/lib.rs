use bsv_middleware_cloudflare::{
    add_cors_headers, init_panic_hook,
    middleware::{
        auth::handle_cors_preflight, process_auth_do_with_body_bounds, sign_json_response,
        AuthMiddlewareOptions, AuthResult,
    },
};

/// bsv-low W-D (2026-09-10): the BRC-104 path's session store is the Durable
/// Object backend (`AuthSessionStore`, one object per session nonce: the record
/// and the replay guard, no KV write per request); KV is the cold path. The
/// class is exported from THIS crate's wasm by the re-export below and bound
/// under this name in `wrangler.low.toml` (both envs) with migration `v10`.
pub const AUTH_SESSION_STORE_BINDING: &str = "AUTH_SESSION_STORE";
pub use bsv_middleware_cloudflare::AuthSessionStore;
use serde_json::json;
use worker::*;

mod broadcast_registry;
pub use broadcast_registry::BroadcastRegistry;
mod api_docs;
mod archive;
pub mod body_bounds;
mod d1;
mod error;
mod retention;
mod routes;
mod send_budget;
mod storage;
mod turn_credentials;
mod types;
pub mod validation;

/// The payment door's reader (0.4.0): a payment's BEEF as a stream, one
/// element in hand; a bundle's verdict is one whole read's. Public beside
/// `payments`, whose check takes its store and its slices.
pub mod beef_door;
mod beef_upload;
mod devices;
mod fcm;
mod fcm_cache;
mod fcm_jwt;
mod fcm_token;
pub mod handoff;
/// The payment door. Public so the deep-BEEF witness
/// (`tests/deep_beef_door.rs`, P0-5b) runs the delivery check itself.
pub mod payments;
mod permissions;
/// The presence read's hops and counts (0.8.2, message box #20).
mod presence;
/// The presence read's counters per reason (0.8.2, message box #20 (e)).
mod presence_counters;
mod r2_presign;

// Durable Objects (M9)
mod hub_forward;
mod message_hub;
// The relay mailbox's R2 (0.8.1): the router, the machine, the SQLite hub.
mod hub_store;
mod mailbox;
mod message_hub_sql;
/// The session lane (bsv-low W-B, register row D10): one BRC-103 handshake per
/// connection, then MAC'd frames — zero wallet calls per frame.
pub mod session_lane;

// Engine.IO + Socket.IO transport layer (M10 Phase A — issue #61).
// `/socket.io/*` traffic lands on the per-sid `EngineIoSession` DO via
// `route_socketio_request`. Phase A is auth-less by design (transport
// proof only); Phase B will add BRC-103 over the `authMessage` event,
// and Phase C bridges into the MessageHub event surface.
mod engineio;

// M11 Phase 2: Worker-side polling-POST/GET that intercepts
// authMessage events to keep them off the per-sid DO cold-start path.
// Everything else falls through to `EngineIoSession`.
mod socketio_worker;

#[event(fetch)]
async fn main(req: Request, env: Env, ctx: Context) -> Result<Response> {
    init_panic_hook();

    // Uniform CORS: never let an `Err` bubble to the worker-macro's fallback
    // `Response::error("INTERNAL SERVER ERROR", 500)` — that response carries NO
    // headers, so a browser reports it as "No 'Access-Control-Allow-Origin'
    // header" + `net::ERR_FAILED` (e.g. a stale-session auth `Err`, a `d1("DB")?`
    // failure, or a `sign_json_response` error on the authenticated
    // `/listMessages` + `/acknowledgeMessage` path). Match the canonical TS
    // server's pre-route CORS middleware: every response, success OR error,
    // leaves here CORS-tagged so the client can always read it.
    Ok(match handle(req, env, ctx).await {
        Ok(resp) => resp,
        Err(e) => {
            console_error!("relay handler returned Err (CORS-tagged 500): {e}");
            cors_error_500()
        }
    })
}

/// Cron entry. Two sweeps share it: the drain of the deferred delivery fees
/// (NL-4b, `payments::run_fee_drain`: a fee whose internalize could not run
/// in its request is recorded here, retried with a backoff, never dropped;
/// and, NL-4c, the payment objects that stored rows have let go of are
/// deleted there when nothing names them), and the transcript-retention TTL
/// backstop (bsv-low #252 stage E).
/// Deployments without a `[triggers]` cron never invoke this; deployments with
/// a cron but no `RETAIN_BOX_PREFIXES` no-op inside the sweep. Retained rows
/// older than `RETAIN_TTL_DAYS` (default 14) are tombstoned then deleted so
/// abandoned games can not accumulate forever.
/// Queue entry: the archive consumer of `relay-archive` (0.8.0, R1). Since
/// 0.8.1 `MessageHubSql` enqueues each change of a mailbox row; the handler
/// upserts D1 idempotently by message id and version and tells the hub what
/// the archive holds (`archive::consume`).
#[event(queue)]
async fn queue(batch: MessageBatch<serde_json::Value>, env: Env, _ctx: Context) -> Result<()> {
    init_panic_hook();
    archive::consume(&batch, &env).await;
    Ok(())
}

#[event(scheduled)]
async fn scheduled(_event: ScheduledEvent, env: Env, _ctx: ScheduleContext) {
    init_panic_hook();
    payments::run_fee_drain(&env).await;
    retention::run_scheduled_sweep(&env).await;
    // The send budget's closed windows (0.4.4, bsv-low #591 M3).
    if let Ok(db) = env.d1("DB") {
        let now = worker::Date::now().as_millis() / 1000;
        send_budget::forget_closed(&db, &send_budget::Budget::from_env(&env), now).await;
        // The TURN budgets' closed windows and the expired credentials.
        turn_credentials::forget_closed(&db, worker::Date::now().as_millis()).await;
    }
}

/// A CORS-bearing 500, built infallibly so the error path can never itself
/// produce a header-less response.
fn cors_error_500() -> Response {
    let body = json!({
        "status": "error",
        "code": "ERR_INTERNAL_ERROR",
        "description": "An internal error has occurred."
    });
    let resp = Response::from_json(&body)
        .map(|r| r.with_status(500))
        .unwrap_or_else(|_| Response::error("Internal Server Error", 500).expect("static 500"));
    add_cors_headers(resp)
}

async fn handle(req: Request, env: Env, ctx: Context) -> Result<Response> {
    // The request's start: every `TRACE_LAT` line of an HTTP route measures
    // from here (`req`, `send.answered` on `/sendMessage` and `/push` alike;
    // 0.6.1, R1 L4).
    let t_req_start = Date::now().as_millis();
    // The presence counters' `sinceMs`: this isolate's first request.
    presence_counters::PRESENCE_COUNTERS.mark_start(t_req_start);
    // The hub store's router (0.8.1): a HUB_STORE that is not kv, sql or
    // kv-drain refuses the boot, every request a typed 500 naming the var,
    // never a silent kv (`hub_store`).
    if let Err(value) = hub_store::HubStore::from_env(&env) {
        let (body, status) = hub_store::refused_boot_answer(&value);
        console_error!("hub_store.refused value={value:?}");
        return Ok(add_cors_headers(
            Response::from_json(&body)?.with_status(status),
        ));
    }
    // CORS preflight — must respond before auth
    if req.method() == Method::Options {
        // bsv-low W-B (D10): the browser's preflight must allow the HTTP
        // lane's headers as well as the middleware's.
        return handle_cors_preflight().map(with_session_lane_cors);
    }

    // OpenAPI spec — public endpoint (no auth required)
    if req.path() == "/api-docs" && req.method() == Method::Get {
        let spec = api_docs::openapi_spec();
        let response = Response::from_json(&spec)?;
        return Ok(add_cors_headers(response));
    }

    // --- BRC-31 auth setup (shared with the WS upgrade path below) ---
    let server_key = env
        .secret("SERVER_PRIVATE_KEY")
        .map_err(|e| Error::from(format!("SERVER_PRIVATE_KEY not set: {}", e)))?
        .to_string();

    // Session TTL is deployment config, not protocol: the default stays 1h;
    // a long-session deployment (e.g. a game table whose multi-hand sitting
    // outlives an hour) sets SESSION_TTL_SECONDS in its wrangler [vars].
    // Floored at 60 — Cloudflare KV rejects `expiration_ttl < 60`, which
    // would silently break session persistence for a misconfigured instance.
    let session_ttl_seconds = env
        .var("SESSION_TTL_SECONDS")
        .ok()
        .and_then(|v| v.to_string().parse().ok())
        .map(|v: u64| v.max(60))
        .unwrap_or(3600);

    let auth_options = AuthMiddlewareOptions {
        server_private_key: server_key,
        allow_unauthenticated: false,
        session_ttl_seconds,
        ..Default::default()
    };

    // --- WebSocket upgrade routing (M9 #38, auth landed in #40) ---
    //
    // Run BRC-31 auth on the upgrade GET, then forward the *verified*
    // request to the per-identity MessageHub DO. The middleware injects
    // the verified `x-bsv-auth-identity-key` header onto the request it
    // hands back, which the DO trusts because DOs are not reachable from
    // the public internet — only from this Worker.
    //
    // No anonymous fallback: anonymous WS would let any caller claim any
    // identity and read mailbox traffic.
    // S3b (LOW) — first-party producer fan-out into public broadcast
    // rooms. Bearer-gated (BROADCAST_TOKEN secret): the producers are OUR
    // workers (the app-layer's BoardView actor), never end users — end
    // users only ever JOIN these rooms. Fan-out rides the EXISTING
    // per-identity /internal/push (each subscriber's DO delivers to its
    // own sockets filtered by joined room). Capped per event.
    // W2-P3/P4 (bsv-low event-driven client, 2026-09-02) — FIRST-PARTY
    // SERVER PUSH: our own workers (the tower, the app-layer) file a DURABLE
    // message into ONE identity's box — stored in D1, live-bridged to the
    // recipient's sockets, acknowledged by the client like any message — so
    // a case snapshot or a money fact reaches the seat as an EVENT and
    // survives a reload (the box replays un-acked rows). Same bearer gate as
    // `/broadcast` (producers are our workers, never end users); the
    // `sender` is the producer's own BRC-103 identity key, trusted under the
    // bearer, and the rest of the body is the exact `/sendMessage` shape
    // (`validate_send_message` + `process_send`: fees, permissions, storage,
    // push and FCM all unchanged). No handshake per event: the bearer IS the
    // producer's credential, exactly as on `/broadcast`.
    if req.method() == Method::Post && req.path() == "/push" {
        let expected = env
            .secret("BROADCAST_TOKEN")
            .map(|s| s.to_string())
            .unwrap_or_default();
        let got = req
            .headers()
            .get("Authorization")?
            .unwrap_or_default()
            .strip_prefix("Bearer ")
            .map(|s| s.to_string())
            .unwrap_or_default();
        if !crate::session_lane::bearer_matches(&got, &expected) {
            return Response::error("unauthorized", 401);
        }
        let mut req = req;
        // The bearer is checked above; the body is read within `/push`'s
        // figure (`body_bounds::PUSH_BODY_BYTES`).
        let raw =
            match read_bearer_body(&mut req, "/push", crate::body_bounds::PUSH_BODY_BYTES).await {
                Ok(raw) => raw,
                Err(refusal) => return Ok(refusal),
            };
        let (sender, send_body) = match split_push_body(&raw, Date::now().as_millis()) {
            Ok(x) => x,
            Err(reason) => return Response::error(reason, 400),
        };
        let db = env.d1("DB")?;
        let store = storage::Storage::new(&db);
        let (body, status) = handle_send_message(&send_body, &sender, &env, &store, &ctx).await;
        console_log!(
            "TRACE_LAT send.answered ms={} path=/push from=req status={}",
            Date::now().as_millis().saturating_sub(t_req_start),
            status
        );
        return Response::from_json(&body).map(|r| r.with_status(status));
    }
    // bsv-low #443 step 4 (2026-09-14): `POST /session/attest` — a first-party
    // DOOR (the app-layer, the tower) asks whether ONE hub-lane call verifies,
    // so it can mint its own lane for that identity without a handshake of
    // its own (the client's first relay socket handshake is the tab's proof;
    // the hub MIRROR of that lane is the identity authority). Bearer-gated
    // like `/push` (the doors hold BROADCAST_TOKEN as RELAY_PUSH_TOKEN and
    // reach us through the RELAY service binding). The body is the hub's
    // verify body verbatim; the answer is `{ok, identity}` or `{ok:false,
    // reason}` — NEVER the key (a door mints its own lane with its own key).
    // The hub's counter moves on a verified attest exactly as on an HTTP-lane
    // call, so an attest cannot be replayed. A hub that cannot be asked is
    // 503 `hub-unavailable` (the door answers 503, never a refusal).
    if req.method() == Method::Post && req.path() == "/session/attest" {
        let expected = env
            .secret("BROADCAST_TOKEN")
            .map(|s| s.to_string())
            .unwrap_or_default();
        let got = req
            .headers()
            .get("Authorization")?
            .unwrap_or_default()
            .strip_prefix("Bearer ")
            .map(|s| s.to_string())
            .unwrap_or_default();
        if !crate::session_lane::bearer_matches(&got, &expected) {
            return Response::error("unauthorized", 401);
        }
        let mut req = req;
        // The bearer is checked above; the body is read within the attest
        // figure (`body_bounds::ATTEST_BODY_BYTES`).
        let raw = match read_bearer_body(
            &mut req,
            "/session/attest",
            crate::body_bounds::ATTEST_BODY_BYTES,
        )
        .await
        {
            Ok(raw) => raw,
            Err(refusal) => return Ok(refusal),
        };
        let body: serde_json::Value = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(e) => return Response::error(format!("invalid attest body: {e}"), 400),
        };
        let identity = body
            .get("identity")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !session_attest_body_ok(&body) {
            return Response::from_json(&serde_json::json!({ "ok": false, "reason": "malformed" }));
        }
        let ask = body.to_string();
        let answer = async {
            let namespace = crate::hub_store::hub_namespace(&env)?;
            let stub = namespace.id_from_name(&identity)?.get_stub()?;
            let hdrs = Headers::new();
            hdrs.set("content-type", "application/json")?;
            let mut init = RequestInit::new();
            init.with_method(Method::Post)
                .with_headers(hdrs)
                .with_body(Some(ask.into()));
            let r = Request::new_with_init("https://do.local/internal/session-verify", &init)?;
            let mut res = stub.fetch_with_request(r).await?;
            res.json::<serde_json::Value>().await
        };
        let answer = crate::hub_forward::with_do_op_timeout(
            answer,
            crate::hub_forward::FORWARD_OP_TIMEOUT_MS,
        )
        .await;
        return match answer {
            Ok(v) => {
                let ok = v.get("ok").and_then(|x| x.as_bool()) == Some(true);
                if ok {
                    console_log!("TRACE_SESSION attest ok identity={}", identity);
                    Response::from_json(&serde_json::json!({ "ok": true, "identity": identity }))
                } else {
                    let reason = v
                        .get("reason")
                        .and_then(|x| x.as_str())
                        .unwrap_or("unknown-session");
                    console_log!(
                        "TRACE_SESSION attest refused identity={} reason={}",
                        identity,
                        reason
                    );
                    Response::from_json(&serde_json::json!({ "ok": false, "reason": reason }))
                }
            }
            Err(e) => {
                console_log!(
                    "TRACE_SESSION attest hub-unavailable identity={} err={e}",
                    identity
                );
                Response::from_json(
                    &serde_json::json!({ "ok": false, "reason": "hub-unavailable" }),
                )
                .map(|r| r.with_status(503))
            }
        };
    }
    if req.method() == Method::Post && req.path() == "/broadcast" {
        let expected = env
            .secret("BROADCAST_TOKEN")
            .map(|s| s.to_string())
            .unwrap_or_default();
        let got = req
            .headers()
            .get("Authorization")?
            .unwrap_or_default()
            .strip_prefix("Bearer ")
            .map(|s| s.to_string())
            .unwrap_or_default();
        if !crate::session_lane::bearer_matches(&got, &expected) {
            return Response::error("unauthorized", 401);
        }
        #[derive(serde::Deserialize)]
        struct BroadcastBody {
            #[serde(alias = "room")]
            box_name: String,
            body: serde_json::Value,
        }
        let mut req = req;
        // The bearer is checked above; the body is read within the broadcast
        // figure (`body_bounds::BROADCAST_BODY_BYTES`).
        let raw = match read_bearer_body(
            &mut req,
            "/broadcast",
            crate::body_bounds::BROADCAST_BODY_BYTES,
        )
        .await
        {
            Ok(raw) => raw,
            Err(refusal) => return Ok(refusal),
        };
        let b: BroadcastBody = match serde_json::from_slice(&raw) {
            Ok(b) => b,
            Err(e) => return Response::error(format!("bad body: {e}"), 400),
        };
        // The broadcast BOX name (e.g. "broadcast-low-board"): the fan-out
        // targets each subscriber's OWN room `<identity>-<box>` (normal
        // ownership; no public rooms exist).
        if !b.box_name.starts_with("broadcast-") {
            return Response::error("box must be broadcast-*", 400);
        }
        let t = fan_out_broadcast(&env, &b.box_name, &b.body).await;
        // bsv-low #668: per-subscriber outcomes so the app layer can count a reached socket apart
        // from a missed one; `pushed` stays the delivered count (the pre-#668 field).
        return Response::from_json(&serde_json::json!({
            "subscribers": t.subscribers,
            "pushed": t.delivered,
            "delivered": t.delivered,
            "noSocket": t.no_socket,
            "timedOut": t.timed_out,
            "failed": t.failed,
            "skipped": t.skipped,
        }));
    }

    if req.path() == "/ws" && is_websocket_upgrade(&req) {
        return route_websocket_upgrade(req, &env, &auth_options).await;
    }

    // --- Socket.IO transport routing (M10 Phase A — issue #61) ---
    //
    // The `/socket.io/*` path family is owned by the Engine.IO + Socket.IO
    // implementation in `src/engineio/`. Phase A is intentionally auth-less:
    // the entire transport is exposed unauthenticated so an unmodified
    // `socket.io-client@4.x` can complete the handshake. Phase B (M10 #61
    // continued) will layer BRC-103 mutual auth over the `authMessage`
    // Socket.IO event, matching the TS `AuthSocketServer` reference. This
    // routing branch MUST run before `process_auth` since polling requests
    // carry no BRC-31 signed headers.
    if req.path().starts_with("/socket.io") {
        return route_socketio_request(req, &env, &ctx).await;
    }

    // --- Per-stage latency instrumentation (bsv-low#249 diagnostic) ---
    //
    // Emits ONE `TRACE_LAT` line per authenticated request with the wall-clock
    // ms spent in (a) BRC-103/104 `process_auth` — which is the *only* place the
    // published bsv-middleware-cloudflare 0.3.0 does UNBOUNDED KV reads
    // (`get_session` / `try_consume_nonce`, no op-timeout) — and (b) the route
    // handler (D1 read_send_context + get_or_create_message_box + insert_message
    // for /sendMessage). This lets the NEXT run empirically pin which stage, if
    // any, burns time on the relay — versus the client-side WS-ack timeout (the
    // measured cause of the ~10.4s `relay.send fail` events in the
    // twoHandRematch-2026-07-23_16-47-30 bundle). Cheap: two `Date::now()` reads
    // + one log line; no allocation on the hot path beyond the format.
    // (`t_req_start` is taken at `handle`'s entry, before any route.)
    let req_method_dbg = req.method();
    let req_path_dbg = req.path();

    // The edge's client address, read before the door: the TURN budget's
    // source group (`/turn-credentials`).
    let client_address = req.headers().get("CF-Connecting-IP").ok().flatten();

    // bsv-low W-B (D10): THE HTTP SESSION LANE. A request carrying
    // `x-low-session` is verified through the identity's hub (the mirror of
    // the socket's lane: the counter and a MAC over the method, the path and
    // the body, no signature, no KV) and its answer is sealed under the same
    // counter; a refusal is 401 `ERR_SESSION_REFUSED {reason}` and the client
    // falls back to BRC-104 for that call. A request without the header
    // takes the full BRC-104 path exactly as before.
    let mut req = req;
    let lane = session_lane_auth(&mut req, &env).await;
    // The door's one 503 is `hub-unavailable` (its refusals are 401s);
    // counted here, outside the door, for the health answer's presence
    // figure (0.8.2, message box #20 (e)).
    if matches!(&lane, Some(Err(refusal)) if refusal.status_code() == 503) {
        presence_counters::PRESENCE_COUNTERS
            .count(presence_counters::PresenceReason::HubUnavailable);
    }
    let (identity_key, req, session, request_body, lane_seal) = match lane {
        Some(Ok(auth)) => (
            auth.identity,
            req,
            None,
            auth.body,
            Some((auth.key, auth.h)),
        ),
        Some(Err(refusal)) => return Ok(refusal),
        None => {
            let auth_result = relay_auth(req, &env, &auth_options).await?;
            match auth_result {
                AuthResult::Authenticated {
                    context,
                    request,
                    session,
                    body,
                } => (context.identity_key, request, session, body, None),
                // Pass middleware responses through unchanged. The middleware's 401
                // for unauthenticated requests emits
                // `{status:"error", code:"UNAUTHORIZED", message:"Mutual-authentication failed!"}`
                // which matches the TS reference server at messagebox.babbage.systems
                // byte-for-byte (verified via tests/e2e_live_parity.py).
                AuthResult::Response(response) => return Ok(response),
            }
        }
    };
    let t_auth_done = Date::now().as_millis();

    let identity_key = identity_key.as_str();
    let db = env.d1("DB")?;
    let store = storage::Storage::new(&db);

    // Transcript retention predicate (bsv-low #252 stage E): a per-request
    // env-var string parse — no KV, no D1. Empty on deployments that don't
    // opt in, in which case every path below behaves exactly as before.
    let retention_cfg = retention::RetentionConfig::from_env(&env);

    // Dispatch authenticated routes
    let path = req.path();
    let method = req.method();
    let (body, status) = match (method, path.as_str()) {
        // /health behind auth matches TS and Go ("all routes require auth").
        // Authed GET /health returns 200; unauthed requests are rejected by
        // the BRC-31 middleware with UNAUTHORIZED + "Mutual-authentication failed!".
        (Method::Get, "/") | (Method::Get, "/health") => {
            let mut health =
                json!({ "status": "success", "message": "rust-message-box is running" });
            // The delivery fees, owed and ended, and the relay's word on
            // wallet-infra's reach into its bucket (0.4.4, bsv-low #591
            // R403-L1). A store that cannot answer leaves the figure out.
            if let Ok(db) = env.d1("DB") {
                if let Ok(fees) = handoff::health_figure(&storage::D1Ledger { db: &db }).await {
                    health["fees"] = fees;
                }
            }
            // The presence read's counts per reason, this isolate's since it
            // started (0.8.2, message box #20 (e); `presence_counters::PresenceCounters`).
            health["presence"] = presence_counters::PRESENCE_COUNTERS.health_json();
            (health, 200)
        }
        (Method::Post, "/sendMessage") => {
            // 0.3.19 (bsv-low loop-10 promotion, the tower review's HIGH-1,
            // 2026-09-09): the FIRST-PARTY boxes (`low_events`, `broadcast-*`)
            // are written only through the bearer-gated `/push` and
            // `/broadcast` — an authenticated end user could otherwise file a
            // forged tower `case` event into a seat's box. Refused here, at
            // the door, before validation (the reference server has no such
            // box; a divergence by design, recorded in bsv-low's register).
            // The body is read once (0.4.4, bsv-low #591 NOTE-4: held to its
            // bound before it is parsed, a byte-array payment read as bytes).
            match validation::read_send_body(&request_body) {
                Err(refused) => refused,
                Ok(body) => match first_party_box_refusal(&body) {
                    Some((status, code, description)) => (
                        json!({ "status": "error", "code": code, "description": description }),
                        status,
                    ),
                    None => handle_send_body(body, identity_key, &env, &store, &ctx).await,
                },
            }
        }
        (Method::Post, "/listMessages") => {
            handle_list_messages(&request_body, identity_key, &env, &store).await
        }
        (Method::Post, "/acknowledgeMessage") => {
            handle_acknowledge_message(&request_body, identity_key, &env, &retention_cfg, &store)
                .await
        }

        // Transcript retention-until-terminal (bsv-low #252 stage E): a
        // reloaded party of a RETAINED box re-fetches the full ordered
        // envelope chain (its own entitlement only — received + authored), and
        // purges its rows once the game is terminal. Both 403 for boxes
        // outside the deployment's RETAIN_BOX_PREFIXES class.
        (Method::Post, "/listTranscript") => {
            retention::handle_list_transcript(
                &request_body,
                identity_key,
                &retention_cfg,
                &store,
                &beef_upload::R2Store::new(&env),
            )
            .await
        }
        (Method::Post, "/purgeTranscript") => {
            retention::handle_purge_transcript(&request_body, identity_key, &retention_cfg, &store)
                .await
        }

        (Method::Post, "/permissions/set") => {
            let answer = permissions::handle_set(&request_body, identity_key, &store).await;
            // 0.8.1: under HUB_STORE = "sql" the identity's hub holds a copy
            // of its permissions for the send path; a change clears it.
            if answer.1 == 200
                && hub_store::HubStore::from_env(&env).ok() == Some(hub_store::HubStore::Sql)
            {
                message_hub_sql::forget_permissions(&env, identity_key).await;
            }
            answer
        }
        (Method::Get, "/permissions/get") => {
            let url = req.url().map_err(|e| Error::from(e.to_string()))?;
            permissions::handle_get(&url, identity_key, &store).await
        }
        (Method::Get, "/permissions/list") => {
            let url = req.url().map_err(|e| Error::from(e.to_string()))?;
            permissions::handle_list(&url, identity_key, &store).await
        }
        (Method::Get, "/permissions/quote") => {
            let url = req.url().map_err(|e| Error::from(e.to_string()))?;
            permissions::handle_quote(&url, identity_key, &store).await
        }

        (Method::Post, "/registerDevice") => {
            devices::handle_register_device(&request_body, identity_key, &store).await
        }
        (Method::Get, "/devices") => devices::handle_list_devices(identity_key, &store).await,

        (Method::Post, "/beef/upload-url") => {
            beef_upload::handle_upload_url(identity_key, &env).await
        }
        // NL-4b: a paid message's BEEF rests in R2 and its row carries the
        // key. One larger than a row ever was is read by its recipient from
        // the bucket, through a presigned GET.
        (Method::Post, "/beef/download-url") => {
            beef_upload::handle_download_url(&request_body, identity_key, &env, &store).await
        }

        // #40 peer-presence polling fallback: is the OWNER of `?room=`
        // currently seated in it (any live raw-WS or socket.io session on
        // their per-identity hub joined to that room)? BRC-31-authed like
        // every route; the caller must know the FULL room id — for LOW that
        // embeds the 64-hex gameId, so presence is only readable by someone
        // already in the game. UX-only (a toast fallback when the WS
        // `peerLeft` push was missed) — never gates money or delivery.
        (Method::Get, "/presence") => {
            let url = req.url().map_err(|e| Error::from(e.to_string()))?;
            handle_presence_route(&url, &env).await
        }

        // Tier-2 rejoin-window signal (UX-only): the STAYING client, once it
        // decides "peer left" and starts its grace ladder, PUBLISHES the
        // deadline it will honor so a crashed/reloaded rejoiner can read the
        // counterparty's REAL running countdown (synchronized) instead of
        // guessing locally. Owner-DO routed + BRC-31 authed exactly like
        // `/presence`. Load-bearing honesty: this number can only ever be
        // CONSERVATIVE (the stayer arms ~30-60s AFTER the true disconnect, so
        // the rejoiner sees AT LEAST the real time) and is NEVER a
        // money/delivery/auth gate — a wrong value can only make the rejoiner
        // hurry or give up (still refunded via the tower case + pre-signed
        // nLockTime refund), or gets overridden by the tower deadline (tier 1).
        (Method::Post, "/rejoin-deadline") => {
            let url = req.url().map_err(|e| Error::from(e.to_string()))?;
            handle_rejoin_deadline_route(&url, &request_body, &env, &ctx).await
        }

        // The ICE servers of a WebRTC hand, TURN credentials included,
        // minted for the authenticated identity from the Worker's TURN key,
        // within the budgets charged before the provider is asked; and the
        // hand's close, revoking a username this identity minted. Both 403
        // unless TURN_CREDENTIALS = "on".
        (Method::Post, "/turn-credentials") => {
            turn_credentials::handle_mint(
                &request_body,
                identity_key,
                client_address.as_deref(),
                &env,
                &db,
            )
            .await
        }
        (Method::Post, "/turn-credentials/revoke") => {
            turn_credentials::revoke::handle_revoke(&request_body, identity_key, &env, &db).await
        }

        _ => (
            json!({ "status": "error", "code": "ERR_NOT_FOUND", "description": "Not Found" }),
            404,
        ),
    };

    let t_route_done = Date::now().as_millis();
    // TRACE_LAT auth_ms = time in process_auth (BRC-104 KV: get_session +
    // try_consume_nonce, UNBOUNDED in 0.3.0); route_ms = time in the handler
    // (for /sendMessage: D1 read_send_context + box + insert_message, which have
    // their own per-op timing under TRACE_LAT send.* in routes::send_message).
    // 0.8.2 (message box #20 (b)): a `/presence` fault names its hop and the
    // hub's undecided answer names itself (`reason=`), so the relay's log
    // alone tells the classes apart; every other line is as before.
    let reason = if req_path_dbg == "/presence" {
        presence::presence_trace_reason(&body, status)
            .map(|r| format!(" reason={r}"))
            .unwrap_or_default()
    } else {
        String::new()
    };
    console_log!(
        "TRACE_LAT req method={:?} path={} auth_ms={} route_ms={} status={} lane={}{}",
        req_method_dbg,
        req_path_dbg,
        t_auth_done.saturating_sub(t_req_start),
        t_route_done.saturating_sub(t_auth_done),
        status,
        if lane_seal.is_some() {
            "session"
        } else {
            "brc104"
        },
        reason
    );
    // 0.6.1 (bsv-low #787): the send's answer time, apart from its hub push,
    // which now runs after the answer (`broadcast.fanout.*` under wait_until).
    if req_path_dbg == "/sendMessage" {
        console_log!(
            "TRACE_LAT send.answered ms={} path=/sendMessage from=req status={}",
            t_route_done.saturating_sub(t_req_start),
            status
        );
    }

    // The answer: signed under BRC-104 when the middleware authenticated;
    // sealed under the session lane's K when the lane did; plain CORS
    // otherwise (never reached with `allow_unauthenticated: false`).
    let answer = match (session, lane_seal) {
        (Some(ref s), _) => {
            sign_json_response(&body, status, &[], s).map_err(|e| Error::from(e.to_string()))
        }
        (None, Some((key, h))) => seal_session_lane_response(&body, status, &key, h),
        (None, None) => {
            let resp = Response::from_json(&body)?.with_status(status);
            Ok(add_cors_headers(resp))
        }
    }?;
    // A 503 `ERR_D1_UNAVAILABLE` says when to come back (message box #22 (a)):
    // `Retry-After`, set on every form of the answer after it is built,
    // outside the BRC-104 signature and the lane's MAC (neither covers it).
    // A presence fault says when to ask again too (0.8.2, message box #20
    // (b): `presence::PRESENCE_RETRY_AFTER_SECS`).
    if let Some(v) = routes::send_message::retry_after(&body, status)
        .or_else(|| presence::presence_retry_after(&body, status))
    {
        answer.headers().set("Retry-After", v)?;
    }
    Ok(answer)
}

// -- bsv-low W-B (D10): the HTTP session lane --------------------------------

/// A request the session lane verified: whose it is, the key to seal the
/// answer with, the counter it came under, and the body the route reads.
struct SessionLaneAuth {
    identity: String,
    key: String,
    h: u64,
    body: Vec<u8>,
}

/// `None`: no `x-low-session` header, the request takes BRC-104.
/// `Some(Ok)`: verified by the identity's hub. `Some(Err)`: the refusal to
/// answer with (401 `ERR_SESSION_REFUSED {reason}`; 503 when the hub could
/// not be asked, so the client falls back rather than reads "refused").
async fn session_lane_auth(
    req: &mut Request,
    env: &Env,
) -> Option<std::result::Result<SessionLaneAuth, Response>> {
    use crate::session_lane as lane;
    let headers = req.headers();
    let id = headers.get(lane::SESSION_HEADER).ok().flatten()?;
    let identity = headers
        .get(lane::SESSION_IDENTITY_HEADER)
        .ok()
        .flatten()
        .unwrap_or_default();
    let h = headers
        .get(lane::SESSION_COUNTER_HEADER)
        .ok()
        .flatten()
        .and_then(|v| lane::parse_counter(&v));
    let mac = headers
        .get(lane::SESSION_MAC_HEADER)
        .ok()
        .flatten()
        .unwrap_or_default();
    let method = req.method();
    let route = req.path();
    let path_and_query = match req.url() {
        Ok(u) => match u.query() {
            Some(q) if !q.is_empty() => format!("{}?{}", u.path(), q),
            _ => u.path().to_string(),
        },
        Err(_) => req.path(),
    };
    let (Some(h), false, false) = (h, identity.is_empty(), mac.is_empty()) else {
        return Some(Err(session_lane_refusal(
            lane::Refusal::Malformed.as_str(),
            401,
        )));
    };
    // The body, read under the lane's own figures before the hub is asked
    // (`body_bounds::read_session_lane_body`): a declared length over
    // `SESSION_LANE_BODY_BYTES` refused unread, the read stopped one byte
    // past it, counted in the lane's total, within the deadline.
    let content_length = req.headers().get("content-length").ok().flatten();
    let read = crate::body_bounds::read_session_lane_body(
        content_length.as_deref(),
        || match req.stream() {
            Ok(stream) => Ok(Some(stream)),
            Err(e @ Error::BodyUsed) => Err(e.to_string()),
            // A request with no body reads as an empty body.
            Err(_) => Ok(None),
        },
        Delay::from(bsv_middleware_cloudflare::DEFAULT_BODY_DEADLINE),
        || Date::now().as_millis(),
    )
    .await;
    let body = match read {
        Ok(Ok(b)) => b,
        Ok(Err(refusal)) => {
            console_log!(
                "TRACE_SESSION http body refused identity={} path={} {}",
                identity,
                path_and_query,
                refusal.log_line()
            );
            return Some(Err(session_lane_body_refusal(&route, &refusal)));
        }
        Err(e) => {
            console_log!("TRACE_SESSION http malformed body: {e}");
            return Some(Err(session_lane_refusal(
                lane::Refusal::Malformed.as_str(),
                401,
            )));
        }
    };
    let digest = bsv_rs::primitives::sha256(&body);
    let ask = json!({
        "id": id,
        "identity": identity,
        "h": h,
        "method": method.as_ref(),
        "path": path_and_query,
        "bodySha256": hex::encode(digest),
        "mac": mac,
    })
    .to_string();
    let answer = async {
        let namespace = crate::hub_store::hub_namespace(env)?;
        let stub = namespace.id_from_name(&identity)?.get_stub()?;
        let hdrs = Headers::new();
        hdrs.set("content-type", "application/json")?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(hdrs)
            .with_body(Some(ask.into()));
        let r = Request::new_with_init("https://do.local/internal/session-verify", &init)?;
        let mut res = stub.fetch_with_request(r).await?;
        res.json::<serde_json::Value>().await
    };
    let answer =
        crate::hub_forward::with_do_op_timeout(answer, crate::hub_forward::FORWARD_OP_TIMEOUT_MS)
            .await;
    let verdict = match answer {
        Ok(v) => v,
        Err(e) => {
            console_log!(
                "TRACE_SESSION http hub-unavailable identity={} path={} err={e}",
                identity,
                path_and_query
            );
            return Some(Err(session_lane_refusal("hub-unavailable", 503)));
        }
    };
    if verdict.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        let reason = verdict
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown-session")
            .to_string();
        console_log!(
            "TRACE_SESSION http refused identity={} path={} h={} reason={}",
            identity,
            path_and_query,
            h,
            reason
        );
        return Some(Err(session_lane_refusal(&reason, 401)));
    }
    let key = verdict
        .get("key")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let verified = verdict
        .get("identity")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    if key.is_empty() || verified != identity {
        return Some(Err(session_lane_refusal(
            lane::Refusal::UnknownSession.as_str(),
            401,
        )));
    }
    console_log!(
        "TRACE_SESSION http ok identity={} path={} h={}",
        identity,
        path_and_query,
        h
    );
    Some(Ok(SessionLaneAuth {
        identity: verified,
        key,
        h,
        body,
    }))
}

/// The lane's answer to a body it did not read on the route at `route`: the
/// relay's own 413 `ERR_BODY_TOO_LARGE`, or the 503 `ERR_AUTH_BODIES_FULL` (with
/// `Retry-After`) and 408 `ERR_AUTH_BODY_TIMEOUT` the BRC-31 door answers
/// (`body_bounds::lane_refusal_answer`), with CORS and the lane's headers.
fn session_lane_body_refusal(
    route: &str,
    refusal: &bsv_middleware_cloudflare::BodyRefusal,
) -> Response {
    let (body, status, retry_after) = crate::body_bounds::lane_refusal_answer(route, refusal);
    match Response::from_json(&body) {
        Ok(r) => {
            let r = with_session_lane_cors(add_cors_headers(r.with_status(status)));
            if let Some(seconds) = retry_after {
                let _ = r.headers().set("Retry-After", &seconds.to_string());
            }
            r
        }
        Err(_) => Response::error("request body refused", status)
            .unwrap_or_else(|_| Response::empty().expect("an empty response builds")),
    }
}

/// A bearer-gated route's body, read after its bearer is checked, within
/// `budget` (`body_bounds::read_bearer_route_body`); the route's refusal
/// (`body_bounds::bearer_refusal_answer`) where it was not read in full, and
/// 400 for a body that could not be read.
async fn read_bearer_body(
    req: &mut Request,
    route: &str,
    budget: u64,
) -> std::result::Result<Vec<u8>, Response> {
    let content_length = req.headers().get("content-length").ok().flatten();
    let read = crate::body_bounds::read_bearer_route_body(
        content_length.as_deref(),
        budget,
        || match req.stream() {
            Ok(stream) => Ok(Some(stream)),
            Err(e @ Error::BodyUsed) => Err(e.to_string()),
            // A request with no body reads as an empty body.
            Err(_) => Ok(None),
        },
        Delay::from(bsv_middleware_cloudflare::DEFAULT_BODY_DEADLINE),
        || Date::now().as_millis(),
    )
    .await;
    let fallback = |status: u16| {
        Response::error("request body refused", status)
            .unwrap_or_else(|_| Response::empty().expect("an empty response builds"))
    };
    match read {
        Ok(Ok(raw)) => Ok(raw),
        Ok(Err(refusal)) => {
            console_log!("{route} body refused {}", refusal.log_line());
            let (body, status, retry_after) =
                crate::body_bounds::bearer_refusal_answer(route, &refusal);
            Err(match Response::from_json(&body) {
                Ok(r) => {
                    let r = r.with_status(status);
                    if let Some(seconds) = retry_after {
                        let _ = r.headers().set("Retry-After", &seconds.to_string());
                    }
                    r
                }
                Err(_) => fallback(status),
            })
        }
        Err(e) => {
            Err(Response::error(format!("bad body: {e}"), 400).unwrap_or_else(|_| fallback(400)))
        }
    }
}

/// The polling POST's refusal of a body it did not read in full, in the
/// transport's plain text (`body_bounds::polling_refusal_answer`): 413, 503
/// with `Retry-After`, or 408.
fn polling_body_refusal(refusal: &bsv_middleware_cloudflare::BodyRefusal) -> Result<Response> {
    let (text, status, retry_after) = crate::body_bounds::polling_refusal_answer(refusal);
    let r = engineio::public_polling_text_response(&text, status)?;
    if let Some(seconds) = retry_after {
        r.headers().set("Retry-After", &seconds.to_string())?;
    }
    Ok(r)
}

/// The lane's refusal body: `{status, code, reason}` with CORS, so a browser
/// client reads the reason and falls back.
fn session_lane_refusal(reason: &str, status: u16) -> Response {
    let body = json!({
        "status": "error",
        "code": crate::session_lane::HTTP_REFUSED_CODE,
        "reason": reason,
        "description": format!("session lane refused: {reason}"),
    });
    match Response::from_json(&body) {
        Ok(r) => with_session_lane_cors(add_cors_headers(r.with_status(status))),
        Err(_) => Response::error("session lane refused", status)
            .unwrap_or_else(|_| Response::empty().expect("an empty response builds")),
    }
}

/// Seal a route's answer under the lane: the body as sent, `x-low-session-n`
/// (the request's `h`) and `x-low-session-mac` over it.
fn seal_session_lane_response(
    body: &serde_json::Value,
    status: u16,
    key: &str,
    h: u64,
) -> Result<Response> {
    use crate::session_lane as lane;
    let text = serde_json::to_string(body)?;
    let mac = lane::response_mac(key, h, &text)
        .ok_or_else(|| Error::from("session lane: the mirror's key is not hex"))?;
    let resp = Response::from_bytes(text.into_bytes())?.with_status(status);
    let headers = resp.headers();
    headers.set("content-type", "application/json")?;
    headers.set(lane::SESSION_COUNTER_HEADER, &h.to_string())?;
    headers.set(lane::SESSION_MAC_HEADER, &mac)?;
    Ok(with_session_lane_cors(add_cors_headers(resp)))
}

/// The middleware's CORS lists are the reference's; the lane's headers are
/// appended (allowed on the request, exposed on the answer).
fn with_session_lane_cors(resp: Response) -> Response {
    use crate::session_lane as lane;
    let headers = resp.headers();
    let allow = headers
        .get("Access-Control-Allow-Headers")
        .ok()
        .flatten()
        .unwrap_or_default();
    let extra_allow = format!(
        "{}, {}, {}, {}",
        lane::SESSION_HEADER,
        lane::SESSION_IDENTITY_HEADER,
        lane::SESSION_COUNTER_HEADER,
        lane::SESSION_MAC_HEADER
    );
    let _ = headers.set(
        "Access-Control-Allow-Headers",
        &if allow.is_empty() {
            extra_allow
        } else {
            format!("{allow}, {extra_allow}")
        },
    );
    let expose = headers
        .get("Access-Control-Expose-Headers")
        .ok()
        .flatten()
        .unwrap_or_default();
    let extra_expose = format!(
        "{}, {}",
        lane::SESSION_COUNTER_HEADER,
        lane::SESSION_MAC_HEADER
    );
    let _ = headers.set(
        "Access-Control-Expose-Headers",
        &if expose.is_empty() {
            extra_expose
        } else {
            format!("{expose}, {extra_expose}")
        },
    );
    resp
}

// -- Route handlers --

/// Thin HTTP wrapper around the shared write path (`routes::send_message::process_send`).
///
/// All write logic — fee resolution, payment internalization, R2 BEEF
/// resolution, D1 insertion, FCM fan-out — is centralised in
/// `routes::send_message`. Both this handler and the WebSocket
/// `sendMessage` event in `message_hub.rs` (M9 #44) call into the same
/// function and translate the structured `SendOutcome` into their
/// respective wire formats. The HTTP `(json, status)` shape produced
/// here is byte-identical to the pre-#44 implementation.
///
/// The answer means DURABLE, not delivered (0.6.1): it is formed once the rows
/// are in D1, and the push to each recipient's hub runs after it under
/// `ctx.wait_until`; delivery is that push or the recipient's next
/// `listMessages`. This is the reference's order (message-box-server stores,
/// answers, and emits to the room without awaiting a delivery ack).
async fn handle_send_message(
    raw_body: &[u8],
    sender_key: &str,
    env: &Env,
    store: &storage::Storage<'_>,
    ctx: &Context,
) -> (serde_json::Value, u16) {
    match validation::read_send_body(raw_body) {
        Err(refused) => refused,
        Ok(body) => handle_send_body(body, sender_key, env, store, ctx).await,
    }
}

/// `handle_send_message` on a body already read (`validation::read_send_body`).
async fn handle_send_body(
    body: serde_json::Value,
    sender_key: &str,
    env: &Env,
    store: &storage::Storage<'_>,
    ctx: &Context,
) -> (serde_json::Value, u16) {
    let validated = match validation::validate_send_value(body) {
        Ok(v) => v,
        Err((body, status)) => {
            return routes::send_message::outcome_to_http(
                routes::send_message::SendOutcome::ValidationError { body, status },
            );
        }
    };
    let sent = routes::send_message::process_send(validated, sender_key, env, store).await;
    routes::send_message::answer_then_defer(sent, |after| ctx.wait_until(after.run(env.clone())))
}

async fn handle_list_messages(
    raw_body: &[u8],
    identity_key: &str,
    env: &Env,
    store: &storage::Storage<'_>,
) -> (serde_json::Value, u16) {
    let validated = match validation::validate_list_messages(raw_body) {
        Ok(v) => v,
        Err(e) => return e,
    };

    // The router (0.8.1): D1 under kv; the caller's hub under sql (the legacy
    // merge done there); D1 and the hub's remaining rows under kv-drain.
    use hub_store::{HubStore, StorePath};
    let path = match HubStore::from_env(env) {
        Ok(store) => store.read_path(),
        Err(value) => return hub_store::refused_boot_answer(&value),
    };
    let listed = match path {
        StorePath::D1 => {
            store
                .list_messages(identity_key, &validated.message_box)
                .await
        }
        StorePath::Mailbox => {
            message_hub_sql::list_on_hub(env, identity_key, &validated.message_box).await
        }
        StorePath::D1AndDrain => match store
            .list_messages(identity_key, &validated.message_box)
            .await
        {
            Ok(d1) => {
                message_hub_sql::drain_list(env, identity_key, &validated.message_box, d1).await
            }
            Err(e) => Err(e),
        },
    };
    let messages = match listed {
        Ok(m) => m,
        Err(e) => return list_store_error(e),
    };

    // Format response: camelCase, body as raw string, timestamps as ISO 8601 for Node parity.
    // A paid row carries the R2 key of its payment and never the BEEF
    // (NL-4b): `handoff::serve_body` streams the bytes back into `payment.tx`
    // for a payment no larger than a row ever was. A body with no such key
    // is not parsed and the bucket is never asked.
    let blobs = beef_upload::R2Store::new(env);
    let mut budget = handoff::ListBudget::default();
    let mut formatted: Vec<serde_json::Value> = Vec::with_capacity(messages.len());
    for row in &messages {
        let stored = row.body.as_deref().unwrap_or("");
        let body = match handoff::serve_body(stored, &blobs, &mut budget).await {
            handoff::Served::Body(body) => body,
            // In the next listing, whole: never served without its payment
            // to a client that would acknowledge it.
            handoff::Served::NextListing => continue,
        };
        formatted.push(json!({
            "messageId": row.message_id.as_deref().unwrap_or(""),
            "body": body,
            "sender": row.sender.as_deref().unwrap_or(""),
            "createdAt": storage::to_iso8601(row.created_at.as_deref()),
            "updatedAt": storage::to_iso8601(row.updated_at.as_deref()),
        }));
    }

    (json!({ "status": "success", "messages": formatted }), 200)
}

/// `/listMessages`'s answer to a storage error (message box #22 (a)): a
/// transient D1 failure is the send path's 503 `ERR_D1_UNAVAILABLE`; any other
/// is the 500 it always was.
fn list_store_error(e: Error) -> (serde_json::Value, u16) {
    routes::send_message::transient_store_answer(e).unwrap_or_else(|| {
        (
            json!({
                "status": "error", "code": "ERR_INTERNAL_ERROR",
                "description": "An internal error has occurred while listing messages."
            }),
            500,
        )
    })
}

/// `/acknowledgeMessage`'s answer to a storage error, as `list_store_error`.
fn acknowledge_store_error(e: Error) -> (serde_json::Value, u16) {
    routes::send_message::transient_store_answer(e).unwrap_or_else(|| {
        (
            json!({
                "status": "error", "code": "ERR_INTERNAL_ERROR",
                "description": "An internal error has occurred while acknowledging the message"
            }),
            500,
        )
    })
}

async fn handle_acknowledge_message(
    raw_body: &[u8],
    identity_key: &str,
    env: &Env,
    retention_cfg: &retention::RetentionConfig,
    store: &storage::Storage<'_>,
) -> (serde_json::Value, u16) {
    let validated = match validation::validate_acknowledge(raw_body) {
        Ok(v) => v,
        Err(e) => return e,
    };

    // The router (0.8.1), as the listing's: D1 under kv; the caller's hub
    // under sql (ids it does not hold acknowledged in D1 there); under
    // kv-drain the hub's ids at the hub and the rest in D1.
    use hub_store::{HubStore, StorePath};
    let path = match HubStore::from_env(env) {
        Ok(store) => store.read_path(),
        Err(value) => return hub_store::refused_boot_answer(&value),
    };
    // For RETAINED boxes (bsv-low #252 stage E) this MARKS delivery instead of
    // deleting — the wire contract (success / 0-affected → 400) is unchanged.
    let acknowledged = match path {
        StorePath::D1 => {
            store
                .acknowledge_messages(identity_key, &validated.message_ids, retention_cfg)
                .await
        }
        StorePath::Mailbox => {
            message_hub_sql::ack_on_hub(env, identity_key, &validated.message_ids, true)
                .await
                .map(|(n, _)| n)
        }
        StorePath::D1AndDrain => {
            match message_hub_sql::ack_on_hub(env, identity_key, &validated.message_ids, false)
                .await
            {
                Ok((n, missing)) if missing.is_empty() => Ok(n),
                Ok((n, missing)) => message_hub_sql::legacy_acknowledge(
                    store,
                    identity_key,
                    &missing,
                    retention_cfg,
                )
                .await
                .map(|d1| n + d1),
                Err(e) => Err(e),
            }
        }
    };
    let deleted = match acknowledged {
        Ok(n) => n,
        Err(e) => return acknowledge_store_error(e),
    };

    if deleted == 0 {
        return (
            json!({
                "status": "error",
                "code": "ERR_INVALID_ACKNOWLEDGMENT",
                "description": "Message not found!"
            }),
            400,
        );
    }

    (json!({ "status": "success" }), 200)
}

/// The three honest answers `GET /presence` can give, and its faults: the
/// #313 (H1) shape, widened in 0.8.2 (message box #20).
///
/// "The owner's hub told us nobody is seated" and "we could not LOOK" are
/// DIFFERENT facts, and the wire must be able to say so. Before #313 the
/// route collapsed the second into the first (`unwrap_or((false, None, None))`
/// gave HTTP 200 `present:false`). A consumer that counts `false` as EVIDENCE
/// (the lobby away tag, #309/#313) would have read one relay-internal blip as
/// "every probed host stepped away at the same instant".
///
/// `HubFault` is therefore a SEPARATE VARIANT, not a flag beside a boolean:
/// its response carries no `present` key at all (and a 503), so the absence
/// is structurally UNREPRESENTABLE as a `false`. Since 0.8.2 it names the hop
/// that failed (`presence::PresenceHop`) and the hub's own `null` is not a
/// fault: it is the third answer, "undecided", a 200 of its own.
///
/// Version of the `GET /presence` ANSWER contract, echoed as `presenceWire`
/// on every HTTP 200.
///
/// - `1` (#313 H1): this relay separates a hub fault from an absence; its
///   absence means "an older relay, whose `present:false` may be fabricated".
///   `present` was a boolean; the hub's `null` was folded into the 503.
/// - `2` (0.8.2, message box #20): `present` is `true`, `false` or `null`.
///   `null` is the hub's own verdict ("undecided": a room inside its
///   departure debounce, or a room the hub holds no sign of), answered as a
///   200, never as `ERR_PRESENCE_UNAVAILABLE`; on LOW's beta relay that fold
///   was the steady 503 of lobby rooms probed at their advert time. A 503
///   now carries `hop` (and `hubStatus` on the `status` hop) and a
///   `Retry-After`. The version moved because the meaning of the answer's
///   `present` moved: a v1 reader taking `present` as a boolean must accept
///   `null` before it reads a v2 relay. `tests/fixtures/presence-wire-v1.json`
///   stays as the record of v1; `presence-wire-v2.json` is the agreement now.
const PRESENCE_WIRE_VERSION: u64 = 2;

enum PresenceRead {
    /// The owner's hub answered. `present` is its real verdict, `None` its
    /// "undecided"; the advisory fields are threaded through only when the
    /// object actually emitted them.
    Answered {
        present: Option<bool>,
        last_seen_ms: Option<u64>,
        rejoin_deadline_ms: Option<u64>,
    },
    /// Could not read: the hop that failed, and the hub's status when the
    /// hop is `status`. NEVER an absence.
    HubFault {
        hop: presence::PresenceHop,
        hub_status: Option<u16>,
    },
}

impl From<&presence::HubVerdict> for PresenceRead {
    fn from(v: &presence::HubVerdict) -> Self {
        match v {
            presence::HubVerdict::Answered {
                present,
                last_seen_ms,
                rejoin_deadline_ms,
            } => PresenceRead::Answered {
                present: *present,
                last_seen_ms: *last_seen_ms,
                rejoin_deadline_ms: *rejoin_deadline_ms,
            },
            presence::HubVerdict::Fault {
                hop, hub_status, ..
            } => PresenceRead::HubFault {
                hop: *hop,
                hub_status: *hub_status,
            },
        }
    }
}

/// #40 - `GET /presence?room=<roomId>`: route to the room OWNER's
/// per-identity MessageHub and ask whether any of their live sessions is
/// joined to it. The owner is the room's `<66-hex-identity>-` prefix; a
/// malformed room is a 400. The hub's verdict (`true`, `false`, `null`) is a
/// 200; a hop that fails is a 503 naming it, one `TRACE_PRESENCE` line and
/// its counter (0.8.2). Still UX-only, never a money/delivery signal.
async fn handle_presence_route(url: &Url, env: &Env) -> (serde_json::Value, u16) {
    let room = url
        .query_pairs()
        .find(|(k, _)| k == "room")
        .map(|(_, v)| v.to_string())
        .unwrap_or_default();
    let owner = room.split_once('-').map(|(id, _)| id).unwrap_or("");
    if owner.len() != 66 || !owner.chars().all(|c| c.is_ascii_hexdigit()) {
        return presence_invalid_room_response();
    }
    let verdict = presence::read_presence(&WorkerPresenceHub { env }, owner, &room).await;
    presence::log_presence_verdict(&verdict, &room, |line| console_log!("{line}"));
    presence_counters::count_presence_verdict(&presence_counters::PRESENCE_COUNTERS, &verdict);
    presence_route_response(&room, &PresenceRead::from(&verdict))
}

/// The owner's hub through the Worker's namespace: each hop that fails is
/// named (`presence::PresenceHop`); the status is read before the body.
struct WorkerPresenceHub<'a> {
    env: &'a Env,
}

impl presence::PresenceHub for WorkerPresenceHub<'_> {
    async fn ask(&self, owner: &str, room: &str) -> presence::HubAnswer {
        use presence::PresenceHop as Hop;
        let env = self.env;
        let namespace =
            crate::hub_store::hub_namespace(env).map_err(|e| (Hop::Namespace, e.to_string()))?;
        let stub = namespace
            .id_from_name(owner)
            .and_then(|id| id.get_stub())
            .map_err(|e| (Hop::Stub, e.to_string()))?;
        // Url::parse_with_params percent-encodes the room for us.
        let do_url = Url::parse_with_params("https://do.local/internal/presence", [("room", room)])
            .map_err(|e| (Hop::Fetch, e.to_string()))?;
        let mut res = stub
            .fetch_with_str(do_url.as_str())
            .await
            .map_err(|e| (Hop::Fetch, e.to_string()))?;
        let status = res.status_code();
        let body = res
            .json::<serde_json::Value>()
            .await
            .map_err(|e| e.to_string());
        Ok((status, body))
    }
}

/// A malformed `?room=` - the caller's bug, not a presence answer. Pure so
/// the cross-repo wire fixture can drive it (a 400 must also read as
/// "unknown" on the client, never as an absence).
fn presence_invalid_room_response() -> (serde_json::Value, u16) {
    (
        json!({
            "status": "error", "code": "ERR_INVALID_ROOM",
            "description": "presence requires ?room=<identity>-<box>"
        }),
        400,
    )
}

/// Build the public `GET /presence` response (body + HTTP status).
///
/// `Answered` is HTTP 200 with `present` as the primary signal (`null` the
/// hub's "undecided"); the advisory `last_seen_ms` (heartbeat, or the last
/// lease or close the hub holds) and `rejoin_deadline_ms` (tier-2 stayer
/// deadline) are threaded through ONLY when `Some`; an absent value OMITS
/// its field (never 0/null), so a client can never misread a missing signal
/// as a real one.
///
/// `HubFault` is HTTP 503 and a body that contains NO `present` key, with
/// the hop that failed (`hop`, and `hubStatus` on the `status` hop). The
/// `Retry-After` header is set by `handle` from the code
/// (`presence::presence_retry_after`).
fn presence_route_response(room: &str, read: &PresenceRead) -> (serde_json::Value, u16) {
    match read {
        PresenceRead::HubFault { hop, hub_status } => {
            let mut body = json!({
                "status": "error",
                "code": presence::PRESENCE_UNAVAILABLE_CODE,
                "hop": hop.as_str(),
                "room": room,
                "description": format!(
                    "presence could not be read (the owner hub's {} hop failed); this is NOT an absence",
                    hop.as_str()
                ),
            });
            if let Some(s) = hub_status {
                body["hubStatus"] = json!(s);
            }
            (body, 503)
        }
        PresenceRead::Answered {
            present,
            last_seen_ms,
            rejoin_deadline_ms,
        } => {
            // `presenceWire` is this producer SELF-IDENTIFYING (#313): it says
            // "the `present` below is a real read; I would have answered 503
            // if I could not look". It rides only the ANSWER, never the fault
            // body. Bump only if the meaning of `present` itself changes (it
            // did in 0.8.2: `null` is an answer, `PRESENCE_WIRE_VERSION`).
            let mut body = json!({
                "status": "success",
                "room": room,
                "present": present,
                "presenceWire": PRESENCE_WIRE_VERSION,
            });
            if let Some(ms) = last_seen_ms {
                body["lastSeenMs"] = json!(ms);
            }
            if let Some(ms) = rejoin_deadline_ms {
                body["rejoinDeadlineMs"] = json!(ms);
            }
            (body, 200)
        }
    }
}

/// Tier-2 WRITE path — `POST /rejoin-deadline?room=<roomId>` with body
/// `{deadlineMs:<u64>}`. Routes to the room OWNER's per-identity MessageHub
/// and stores the deadline the STAYING player will honor, so a rejoiner's
/// `GET /presence` reads back the counterparty's real running countdown.
/// A malformed room is a 400 (mirrors `/presence`); a missing/invalid
/// `deadlineMs` is a 400. The cross-DO hop is best-effort/fail-quiet (like
/// `remember_room_peer`): a hop failure still returns success — this is a
/// UX signal, never a money/delivery gate, so a lost write only costs the
/// rejoiner tier-1/tier-3/tier-4 fallback, never safety.
async fn handle_rejoin_deadline_route(
    url: &Url,
    raw_body: &[u8],
    env: &Env,
    ctx: &Context,
) -> (serde_json::Value, u16) {
    let room = url
        .query_pairs()
        .find(|(k, _)| k == "room")
        .map(|(_, v)| v.to_string())
        .unwrap_or_default();
    let owner = room.split_once('-').map(|(id, _)| id).unwrap_or("");
    if owner.len() != 66 || !owner.chars().all(|c| c.is_ascii_hexdigit()) {
        return (
            json!({
                "status": "error", "code": "ERR_INVALID_ROOM",
                "description": "rejoin-deadline requires ?room=<identity>-<box>"
            }),
            400,
        );
    }
    let deadline_ms = match serde_json::from_slice::<serde_json::Value>(raw_body)
        .ok()
        .and_then(|v| v.get("deadlineMs").and_then(|d| d.as_u64()))
    {
        Some(ms) => ms,
        None => {
            return (
                json!({
                    "status": "error", "code": "ERR_INVALID_DEADLINE",
                    "description": "rejoin-deadline requires body {deadlineMs:<u64>}"
                }),
                400,
            )
        }
    };
    // Best-effort cross-DO write. Any hop that fails is swallowed (the
    // client's countdown simply falls back a tier); we never surface it.
    // The hub answers with the room's remembered COUNTERPARTY (the seat that
    // posted into this room) when it has one.
    let peer: Option<String> = async {
        let namespace = crate::hub_store::hub_namespace(env).ok()?;
        let stub = namespace.id_from_name(owner).ok()?.get_stub().ok()?;
        let do_url = Url::parse_with_params(
            "https://do.local/internal/rejoin-deadline",
            [("room", room.as_str())],
        )
        .ok()?;
        let headers = Headers::new();
        headers.set("content-type", "application/json").ok()?;
        let payload = json!({ "deadlineMs": deadline_ms }).to_string();
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(payload.into()));
        let req = Request::new_with_init(do_url.as_str(), &init).ok()?;
        let mut res = stub.fetch_with_request(req).await.ok()?;
        let body: serde_json::Value = res.json().await.ok()?;
        body.get("peer")
            .and_then(|p| p.as_str())
            .map(|p| p.to_ascii_lowercase())
    }
    .await;
    // Tier-2 as an EVENT (bsv-low 2026-09-05): file a `ladder` event into the
    // counterparty's `low_events` box so a leaver's HOME re-reads this seat's
    // presence now, not at the next list change / block. Stored + live-bridged
    // + replayed like every first-party event; best-effort, never a gate.
    let mut ladder = "no-peer";
    if let Some(peer) = peer.as_deref() {
        let now_ms = Date::now().as_millis();
        match ladder_event_push_body(owner, peer, &room, deadline_ms, now_ms) {
            Some(raw) => {
                ladder = "not-filed";
                if let Ok((sender, send_body)) = split_push_body(&raw, now_ms) {
                    if let Ok(db) = env.d1("DB") {
                        let store = storage::Storage::new(&db);
                        let (_, status) =
                            handle_send_message(&send_body, &sender, env, &store, ctx).await;
                        ladder = if (200..300).contains(&status) {
                            "filed"
                        } else {
                            "refused"
                        };
                        if ladder == "refused" {
                            console_log!("/rejoin-deadline: ladder event refused (HTTP {status}) for room {room}");
                        }
                    }
                }
            }
            None => ladder = "not-a-game-room",
        }
    }
    (
        json!({ "status": "success", "room": room, "ladder": ladder }),
        200,
    )
}

// Auth-layer error responses (`{code:"UNAUTHORIZED", message:"..."}`) are
// emitted by bsv-middleware-cloudflare directly, matching the TS reference
// server at messagebox.babbage.systems byte-for-byte. No per-path rewriter
// needed — 11/12 live-parity tests against that server pass identical.

// --- WebSocket upgrade helpers (M9 #38) ---

/// True if the request advertises `Upgrade: websocket`. Matches case-insensitively.
fn is_websocket_upgrade(req: &Request) -> bool {
    req.headers()
        .get("upgrade")
        .ok()
        .flatten()
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false)
}

/// Route a WebSocket upgrade to the per-identity MessageHub DO instance.
///
/// Runs BRC-31 mutual auth on the upgrade GET via `process_auth`. On
/// success the verified peer identity drives `idFromName` so the socket
/// lands on that identity's hub. On failure the middleware response is
/// returned unchanged — it already carries the parity wire shape
/// `{code:"UNAUTHORIZED",message:"Mutual-authentication failed!",status:"error"}`.
///
/// The forwarded request includes the BRC-104 `x-bsv-auth-identity-key`
/// header, which the DO reads to populate its per-socket attachment
/// (#41). DOs trust that header because they are only reachable from
/// this Worker — the public internet cannot hit them directly.
async fn route_websocket_upgrade(
    req: Request,
    env: &Env,
    auth_options: &AuthMiddlewareOptions,
) -> Result<Response> {
    let auth_result = relay_auth(req, env, auth_options).await?;

    let (identity_key, request) = match auth_result {
        AuthResult::Authenticated {
            context, request, ..
        } => (context.identity_key, request),
        // Pass middleware responses (incl. UNAUTHORIZED 401) straight
        // through — the wire shape is already correct.
        AuthResult::Response(response) => return Ok(response),
    };

    let namespace = crate::hub_store::hub_namespace(env)?;
    let stub = namespace.id_from_name(&identity_key)?.get_stub()?;
    stub.fetch_with_request(request).await
}

/// Every call of the BRC-31 layer: `process_auth_do_with_body_bounds` with
/// the relay's figures (`body_bounds::auth_body_bounds()`: at most
/// `validation::SEND_BODY_BYTES` of one request, `AUTH_HELD_BODY_BYTES` held
/// at once, the default deadline). The layer's 413 `ERR_AUTH_BODY_TOO_LARGE`
/// is answered as the relay's own 413 `ERR_BODY_TOO_LARGE` for the request's
/// route (`body_bounds::layer_refusal_answer`), unsigned and with the CORS headers,
/// as no caller is authenticated yet; every other answer of the layer (its 503
/// `ERR_AUTH_BODIES_FULL` with `Retry-After`, its 408 `ERR_AUTH_BODY_TIMEOUT`,
/// its 401) goes to the sender unchanged.
async fn relay_auth(
    req: Request,
    env: &Env,
    auth_options: &AuthMiddlewareOptions,
) -> Result<AuthResult> {
    let route = req.path();
    let auth_result = process_auth_do_with_body_bounds(
        req,
        env,
        auth_options,
        AUTH_SESSION_STORE_BINDING,
        body_bounds::auth_body_bounds(),
    )
    .await
    .map_err(|e| Error::from(e.to_string()))?;
    match auth_result {
        AuthResult::Response(mut response) if response.status_code() == 413 => {
            let layer: serde_json::Value = response
                .cloned()?
                .json()
                .await
                .unwrap_or(serde_json::Value::Null);
            match body_bounds::layer_refusal_answer(&route, 413, &layer) {
                Some((body, status)) => Ok(AuthResult::Response(add_cors_headers(
                    Response::from_json(&body)?.with_status(status),
                ))),
                None => Ok(AuthResult::Response(response)),
            }
        }
        other => Ok(other),
    }
}

// --- Socket.IO transport routing (M10 Phase A — issue #61) ---

/// Route a `/socket.io/*` request to the appropriate `EngineIoSession`
/// Durable Object.
///
/// There are three relevant request shapes:
///
/// 1. **Handshake** — `GET /socket.io/?EIO=4&transport=polling&t=<rand>`
///    with NO `sid` query parameter. We mint a fresh sid, route to a
///    fresh DO via `idFromName(sid)`, and let the DO produce the
///    Engine.IO `0` open packet.
///
/// 2. **Polling poll/post** — `GET|POST /socket.io/?...&sid=<sid>`. We
///    extract the sid from the query string and route to the same DO.
///
/// 3. **WebSocket upgrade** — `GET /socket.io/?...&transport=websocket
///    &sid=<sid>` with `Upgrade: websocket`. Same routing rule as case 2;
///    the DO accepts the WS pair.
///
/// Phase A is intentionally auth-less. Phase B will wrap the surface in
/// BRC-103 over the `authMessage` event.
async fn route_socketio_request(mut req: Request, env: &Env, ctx: &Context) -> Result<Response> {
    // message box #44: the Worker's entry line times a request from here.
    let received_at_ms = Date::now().as_millis();
    let url = req.url()?;
    let qp: std::collections::HashMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

    let sid_opt = qp.get("sid").map(String::as_str).filter(|s| !s.is_empty());
    let transport = qp.get("transport").map(String::as_str).unwrap_or("");

    let namespace = match env.durable_object("ENGINEIO_SESSION") {
        Ok(n) => n,
        Err(e) => {
            socketio_worker::entry_binding_fault(transport, sid_opt.unwrap_or("-"), received_at_ms);
            return Err(e);
        }
    };

    if sid_opt.is_none() {
        // Only a polling GET with no sid is a valid handshake.
        if req.method() != Method::Get || transport != "polling" {
            return Response::error(
                "/socket.io: missing sid (only polling GET handshakes may omit it)",
                400,
            );
        }
        // M11 Phase 1: stateless handshake.
        //
        // The Engine.IO `0{...}` open packet is a static-format reply
        // (sid + heartbeat config + upgrade list); the DO's `handle_init`
        // just constructs it from `open_handshake_packet`. We generate
        // sid in the Worker and build the open packet directly, then
        // fire `ctx.wait_until` on the `__init` fetch so the DO cold-
        // starts in the background WHILE the client is processing the
        // handshake response, firing `'connect'`, emitting `authenticated`,
        // and doing the BRC-103 round-trip. The DO is usually warm by
        // the time the client's polling-POST lands.
        //
        // Net effect: the DO cold-start cost is removed from the
        // critical-path 5s auth budget, recovering ~50-500ms in the
        // median case and up to several seconds on cold edges.
        let sid = engineio::make_session_id();
        let body = engineio::open_handshake_packet(&sid).encode();
        let response = engineio::public_polling_text_response(&body, 200)?;

        // Fire-and-forget warm-up. `wait_until` extends the Worker's
        // event lifetime to cover this future, so it completes even
        // after the response is sent. Errors are swallowed — a
        // warm-up failure will surface as a normal cold-start on the
        // next request to the DO; nothing breaks.
        let warm_sid = sid.clone();
        let namespace = namespace;
        ctx.wait_until(async move {
            let init_url = format!("https://socketio.internal/__init?sid={warm_sid}");
            if let Ok(stub) = namespace
                .id_from_name(&warm_sid)
                .and_then(|id| id.get_stub())
            {
                let _ = stub.fetch_with_str(&init_url).await;
            }
        });
        return Ok(response);
    }

    let sid = sid_opt.expect("sid present");

    // M11 Phase 2 — Worker handles ALL polling traffic. KV is the
    // polling cache for queues and CONNECT/closed flags. BRC-103 auth is
    // synchronously committed in the sid DO before the Worker replies.
    // WS upgrade reads that same authority and accepts the attachment.
    if transport == "polling" {
        match req.method() {
            Method::Post => {
                // The batch is read within `body_bounds::POLLING_POST_BODY_BYTES`
                // (the handshake's `maxPayload`), counted in the polling POST's
                // own total, within the default deadline.
                let content_length = req.headers().get("content-length").ok().flatten();
                let read = crate::body_bounds::read_polling_post_body(
                    content_length.as_deref(),
                    || match req.stream() {
                        Ok(stream) => Ok(Some(stream)),
                        Err(e @ Error::BodyUsed) => Err(e.to_string()),
                        // A request with no body reads as an empty batch.
                        Err(_) => Ok(None),
                    },
                    Delay::from(bsv_middleware_cloudflare::DEFAULT_BODY_DEADLINE),
                    || Date::now().as_millis(),
                )
                .await;
                let body = match read {
                    Ok(Ok(raw)) => String::from_utf8_lossy(&raw).into_owned(),
                    Ok(Err(refusal)) => {
                        let elapsed = Date::now().as_millis().saturating_sub(received_at_ms);
                        let (_, line) = socketio_worker::entry_line(
                            "refused",
                            "polling",
                            sid,
                            refusal.code(),
                            elapsed,
                        );
                        console_warn!("{line}");
                        return polling_body_refusal(&refusal);
                    }
                    // A body that could not be read reads as an empty batch.
                    Err(_) => String::new(),
                };
                return socketio_worker::handle_polling_post(&body, env, sid, received_at_ms).await;
            }
            Method::Get => {
                return socketio_worker::handle_polling_get(env, sid).await;
            }
            _ => {}
        }
    }

    // WS upgrade and anything else (transport=websocket Upgrade GET):
    // route to the per-sid DO unchanged; the request leaves the Worker's
    // entry line when the DO refuses it, faults, or has not answered by the
    // client's attach wait (message box #44).
    socketio_worker::forward_to_session(&namespace, req, sid, transport, received_at_ms).await
}

/// The LOW lobby-watcher broadcast box (the app-layer's `lobby` producer
/// fans into it; since 2026-09-05 the relay itself does too, for a WAITING
/// host's departure — see `lobby_departure_body`).
pub(crate) const LOBBY_BROADCAST_BOX: &str = "broadcast-low-lobby";
/// The room-suffix prefix a WAITING LOW host occupies for its whole wait
/// (`lobbyPairing.lobbyBox` → `low_lobby_<gameId>`); the felt's game box is
/// `low_game_<gameId>`.
pub(crate) const LOBBY_ROOM_PREFIX: &str = "low_lobby_";
pub(crate) const GAME_ROOM_PREFIX: &str = "low_game_";
/// The seat's first-party SERVER-EVENT box (LOW `lowEvents.ts EVENTS_BOX`):
/// our own workers file snapshots there through `/push`; the relay files the
/// tier-2 `ladder` event there itself (`ladder_event_push_body`).
pub(crate) const EVENTS_BOX: &str = "low_events";

/// `<66-hex owner>-<suffix>` → `(owner, suffix)`; anything else → None.
pub(crate) fn split_owner_room(room: &str) -> Option<(&str, &str)> {
    let (owner, suffix) = room.split_once('-')?;
    (owner.len() == 66 && owner.chars().all(|c| c.is_ascii_hexdigit()) && !suffix.is_empty())
        .then_some((owner, suffix))
}

/// Is this the room a WAITING LOW host occupies (the lobby-liveness probe's
/// target)? Its departure has no counterparty room to push `peerLeft` into —
/// the watchers are the whole lobby, reached through the broadcast box.
pub(crate) fn is_lobby_room(room: &str) -> bool {
    // EXACTLY `low_lobby_<64-hex gameId>` — the joiner's `low_lobby_<gid>_ack`
    // box is not a waiting host's room (full18 run 2: every seat departure
    // fanned a bogus host-left into the whole lobby through the ack box).
    split_owner_room(room).is_some_and(|(_, suffix)| {
        suffix
            .strip_prefix(LOBBY_ROOM_PREFIX)
            .is_some_and(|gid| gid.len() == 64 && gid.chars().all(|c| c.is_ascii_hexdigit()))
    })
}

/// The `lobby` broadcast body for a waiting host's CONFIRMED departure (the
/// hub's debounce already ruled out a flap). Same envelope the app-layer's
/// advert-change producer sends (`{kind:"lobby", at, changes:[…]}`): a SIGNAL
/// to refetch + re-probe, never the truth itself — the watcher's presence
/// read decides, and its confirm window (`AWAY_CONFIRM_MS`) outlasts the
/// host's own room re-join repair. bsv-low 2026-09-05 (full18 re-run,
/// class L): with the probe running only on list changes, a QUIET lobby
/// could never learn a host had died — the 2026-09-03 event-driven client
/// had removed the 15 s cadence and nothing replaced the signal.
pub(crate) fn lobby_departure_body(
    room: &str,
    leaver: &str,
    at_ms: u64,
) -> Option<serde_json::Value> {
    let (owner, suffix) = split_owner_room(room)?;
    let game_id = suffix.strip_prefix(LOBBY_ROOM_PREFIX)?;
    if game_id.is_empty() {
        return None;
    }
    Some(json!({
        "kind": "lobby",
        "at": at_ms,
        "changes": [{
            "kind": "host-left",
            "hostIdentity": owner,
            "leaver": leaver,
            "gameId": game_id,
            "room": room,
        }],
    }))
}

/// The `/push`-shaped body (flat form: `split_push_body` wraps it and mints
/// the message id) filing a tier-2 `ladder` event into the COUNTERPARTY's
/// `low_events` box when the STAYER publishes its rejoin deadline for
/// `<owner>-low_game_<gameId>`. Sender = the stayer (the authed caller — the
/// relay speaks in its name, exactly as the presence read answers in it).
/// The leaver's home re-reads the stayer's presence on the event; the body
/// is a CARRIER (nothing is believed off `deadlineMs` itself). bsv-low
/// 2026-09-05 (full18 run 1 + re-run, class F): the leaver's tier-2 countdown
/// could not arrive inside a 20 s grace because the home re-read presence
/// only on list changes and block events.
pub(crate) fn ladder_event_push_body(
    owner: &str,
    peer: &str,
    room: &str,
    deadline_ms: u64,
    at_ms: u64,
) -> Option<Vec<u8>> {
    let (room_owner, suffix) = split_owner_room(room)?;
    if room_owner != owner {
        return None;
    }
    let game_id = suffix.strip_prefix(GAME_ROOM_PREFIX)?;
    if game_id.len() != 64 || !game_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    if !validation::is_valid_pubkey(peer) || peer.eq_ignore_ascii_case(owner) {
        return None;
    }
    Some(
        json!({
            "sender": owner,
            "recipient": peer,
            "messageBox": EVENTS_BOX,
            "body": {
                "v": 1,
                "kind": "ladder",
                "gameId": game_id,
                "stayer": owner,
                "deadlineMs": deadline_ms,
                "at": at_ms,
            },
        })
        .to_string()
        .into_bytes(),
    )
}

/// bsv-low #668: one subscriber's delivery outcome in a `/broadcast` fan-out. A refused
/// `/internal/push` carries the hub's `{delivered, socketioDelivered}` so the caller can tell a
/// socket that was reached from one that was not, and a cold/hung hub DO from a transport fault.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PushOutcome {
    /// The hub answered 2xx and at least one live socket in the room took the frame.
    Delivered,
    /// The hub answered 2xx but no live socket had joined the room (`delivered == 0`): the
    /// subscriber picks the message up on its next `listMessages`. Built only from a real hub answer
    /// (`classify_push_answer`, wasm); the host lib never constructs it (the pins build it directly).
    #[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
    NoSocket,
    /// The per-push [`hub_forward::FORWARD_OP_TIMEOUT_MS`] bound fired (a cold/relocating hub DO):
    /// the push is dropped and RETRIED once if the fan-out budget allows.
    TimedOut,
    /// A transport error or a non-2xx from the hub (not a timeout).
    Failed,
    /// Not attempted: the fan-out's wall budget was spent before this subscriber. The client's poll
    /// belt and the next pot event recover it.
    Skipped,
}

/// bsv-low #668: at most this many hub pushes in flight at once (the 16 registry reads' own pattern,
/// `lib.rs:1500`). The whole room then delivers in about ONE hub round-trip rather than N in series,
/// and one cold DO can stall at most its own window, never the subscribers behind it.
pub(crate) const BROADCAST_FANOUT_CONCURRENCY: usize = 32;
/// bsv-low #668: the fan-out's whole wall budget. Subscribers reached after it is spent are
/// `Skipped` (recovered by the client poll and the next event). Below the app layer's 20 s announce
/// wall (`low-app-layer` `ANNOUNCE_WALL_MS`) so a normal room answers inside the announce's window.
pub(crate) const BROADCAST_FANOUT_WALL_BUDGET_MS: u64 = 15_000;
/// The hard ceiling on a single fan-out (unchanged from the sequential loop).
pub(crate) const BROADCAST_FANOUT_CAP: usize = 500;

/// A fan-out's per-subscriber tally (for the `/broadcast` answer and the log line).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct FanOut {
    pub subscribers: usize,
    pub delivered: u32,
    pub no_socket: u32,
    pub timed_out: u32,
    pub failed: u32,
    pub skipped: u32,
}

impl FanOut {
    fn of(subscribers: usize, outcomes: &[PushOutcome]) -> Self {
        let mut t = FanOut {
            subscribers,
            ..Default::default()
        };
        for o in outcomes {
            match o {
                PushOutcome::Delivered => t.delivered += 1,
                PushOutcome::NoSocket => t.no_socket += 1,
                PushOutcome::TimedOut => t.timed_out += 1,
                PushOutcome::Failed => t.failed += 1,
                PushOutcome::Skipped => t.skipped += 1,
            }
        }
        t
    }
}

/// bsv-low #668: poll every future of one window CONCURRENTLY, writing each to `out[i]` as it
/// resolves and dropping it then. On the single-threaded Worker this keeps every hub fetch of the
/// window in flight at once, so a push that resolves LATE (a cold DO) never holds back the ones that
/// resolve first. Pure `poll_fn` (the `with_do_op_timeout` idiom), so the pins drive it on the host.
async fn join_window<Fut>(items: Vec<(usize, Fut)>, out: &mut [PushOutcome])
where
    Fut: std::future::Future<Output = PushOutcome>,
{
    use std::task::Poll;
    let mut futs: Vec<Option<(usize, std::pin::Pin<Box<Fut>>)>> = items
        .into_iter()
        .map(|(i, f)| Some((i, Box::pin(f))))
        .collect();
    let mut remaining = futs.len();
    std::future::poll_fn(|cx| {
        for slot in futs.iter_mut() {
            if let Some((i, f)) = slot {
                if let Poll::Ready(o) = f.as_mut().poll(cx) {
                    out[*i] = o;
                    *slot = None;
                    remaining -= 1;
                }
            }
        }
        if remaining == 0 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await
}

/// bsv-low #668: drive the pushes of `idxs` in windows of `width`, each window concurrent
/// ([`join_window`]). Before each window, stop if the wall budget is spent (leaving the rest at
/// their current outcome, `Skipped` on the first pass). `push(i, attempt)` is the caller's one
/// bounded push.
async fn drive_windows<F, Fut>(
    idxs: &[usize],
    attempt: u32,
    width: usize,
    out: &mut [PushOutcome],
    now: &dyn Fn() -> u64,
    deadline_ms: u64,
    push: &F,
) where
    F: Fn(usize, u32) -> Fut,
    Fut: std::future::Future<Output = PushOutcome>,
{
    for window in idxs.chunks(width.max(1)) {
        if now() >= deadline_ms {
            break;
        }
        let items: Vec<(usize, Fut)> = window.iter().map(|&i| (i, push(i, attempt))).collect();
        join_window(items, out).await;
    }
}

/// bsv-low #668: the fan-out POLICY, pure and host-testable. Drive `count` pushes with at most
/// `width` in flight; a push that times out is retried ONCE (attempt 1) when the budget still has
/// room. `now`/`deadline_ms` bound the whole fan-out. Each `push(i, attempt)` is the caller's own
/// per-push-bounded delivery (the Worker wraps the hub fetch in `with_do_op_timeout`).
pub(crate) async fn fan_out_with<F, Fut>(
    count: usize,
    width: usize,
    now: &dyn Fn() -> u64,
    deadline_ms: u64,
    push: F,
) -> Vec<PushOutcome>
where
    F: Fn(usize, u32) -> Fut,
    Fut: std::future::Future<Output = PushOutcome>,
{
    let mut out = vec![PushOutcome::Skipped; count];
    let all: Vec<usize> = (0..count).collect();
    drive_windows(&all, 0, width, &mut out, now, deadline_ms, &push).await;
    // One retry of the timed-out pushes, within the same request, only if the budget allows
    // (`FORWARD_OP_TIMEOUT_MS` was dropped; a fresh subrequest typically routes to a now-warm DO).
    //
    // LOW-1 (lens fold): every broadcast payload MUST be client-idempotent. There is no server
    // dedup on the hub's `/internal/push` (it is emit-only, unlike the forward path's
    // `INSERT OR IGNORE` on a unique key), and a push the per-push bound recorded as `TimedOut`
    // may have LANDED on the platform before the bound dropped the answer, so this one retry can
    // double-emit to a live socket. Only `TimedOut` is retried: a transport `Failed` (a non-2xx or
    // connection error) is NOT, because a non-2xx is deterministic (a retry repeats it) and a
    // transient transport error is left to the client's poll belt.
    let retry: Vec<usize> = (0..count)
        .filter(|&i| out[i] == PushOutcome::TimedOut)
        .collect();
    if !retry.is_empty() && now() < deadline_ms {
        drive_windows(&retry, 1, width, &mut out, now, deadline_ms, &push).await;
    }
    out
}

/// Classify one hub `/internal/push` answer (bsv-low #668): a non-2xx is `Failed`; a 2xx with at
/// least one socket reached is `Delivered`, else `NoSocket` (an unparseable 2xx body counts as
/// delivered, the pre-#668 contract: the push landed).
#[cfg(target_arch = "wasm32")]
async fn classify_push_answer(resp: &mut Response) -> PushOutcome {
    let code = resp.status_code();
    if !(200..300).contains(&code) {
        return PushOutcome::Failed;
    }
    match resp.json::<serde_json::Value>().await {
        Ok(v) => {
            let reached =
                v["delivered"].as_u64().unwrap_or(0) + v["socketioDelivered"].as_u64().unwrap_or(0);
            if reached >= 1 {
                PushOutcome::Delivered
            } else {
                PushOutcome::NoSocket
            }
        }
        Err(_) => PushOutcome::Delivered,
    }
}

/// Fan ONE body into every subscriber's own `<identity>-<box_name>` room
/// (the `/broadcast` route's core, shared with the hub's lobby-departure
/// producer). bsv-low #668: the fan-out is BOUNDED-CONCURRENT ([`fan_out_with`]), each hub push
/// bounded by [`hub_forward::FORWARD_OP_TIMEOUT_MS`] (so one cold/hung hub DO cannot stall the
/// subscribers behind it) and retried once on a timeout; the whole fan-out is bounded by
/// [`BROADCAST_FANOUT_WALL_BUDGET_MS`]. Returns the per-subscriber [`FanOut`] tally. Best-effort per
/// hub; a shard read failure is logged as a partial fan-out.
///
/// CONSTRAINT (lens LOW-1): this is a SHARED primitive (the pots announce and the lobby host-left
/// both fan through it), and every payload fanned here MUST be client-idempotent. There is no
/// server dedup on the hub's `/internal/push` (it is emit-only), and the one retry of a `TimedOut`
/// push can double-emit to a live socket (the first attempt may have landed before the per-push
/// bound dropped it). Both current payloads satisfy this (pots dedup on `intentId` and re-read
/// rows; a duplicate lobby `peerGone` is a no-op); a new caller must too.
pub(crate) async fn fan_out_broadcast(
    env: &Env,
    box_name: &str,
    body: &serde_json::Value,
) -> FanOut {
    let Ok(reg) = env.durable_object("BROADCAST_REGISTRY") else {
        return FanOut::default();
    };
    // 16 nibble-shards, read in parallel (see the join-notify twin).
    let mut shard_futs = Vec::new();
    for shard in "0123456789abcdef".chars() {
        let Ok(stub) = reg
            .id_from_name(&format!("v1:{shard}"))
            .and_then(|i| i.get_stub())
        else {
            continue;
        };
        shard_futs.push(async move { stub.fetch_with_str("https://registry/list").await });
    }
    let mut identities: Vec<String> = Vec::new();
    for fut in shard_futs {
        match fut.await {
            Ok(mut r) => {
                if let Some(list) = r.json::<serde_json::Value>().await.ok().and_then(|v| {
                    serde_json::from_value::<Vec<String>>(v["identities"].clone()).ok()
                }) {
                    identities.extend(list);
                }
            }
            Err(e) => {
                console_log!("broadcast {box_name}: a registry shard failed (partial fan-out): {e}")
            }
        }
    }
    let Ok(namespace) = crate::hub_store::hub_namespace(env) else {
        return FanOut::of(identities.len(), &[]);
    };
    if identities.len() > BROADCAST_FANOUT_CAP {
        console_log!(
            "broadcast {box_name}: fan-out CAPPED at {} of {} subscribers (scale note: shard)",
            BROADCAST_FANOUT_CAP,
            identities.len()
        );
    }
    identities.truncate(BROADCAST_FANOUT_CAP);
    let message_id = format!("bcast-{}", Date::now().as_millis());
    let deadline_ms = Date::now().as_millis() + BROADCAST_FANOUT_WALL_BUDGET_MS;
    let now = || Date::now().as_millis();
    // Capture by shared reference (all Copy), so each concurrent push future holds its own copy.
    let identities_ref = &identities;
    let message_id_ref = message_id.as_str();
    let namespace_ref = &namespace;
    let push = move |i: usize, _attempt: u32| async move {
        let identity = &identities_ref[i];
        let Ok(stub) = namespace_ref
            .id_from_name(identity)
            .and_then(|i| i.get_stub())
        else {
            return PushOutcome::Failed;
        };
        let push = serde_json::json!({
            "roomId": format!("{identity}-{box_name}"),
            "sender": "broadcast-producer",
            "messageId": message_id_ref,
            "body": body,
        })
        .to_string();
        let mut init = RequestInit::new();
        init.with_method(Method::Post);
        init.with_body(Some(push.into()));
        let Ok(preq) = Request::new_with_init("https://hub/internal/push", &init) else {
            return PushOutcome::Failed;
        };
        #[cfg(target_arch = "wasm32")]
        {
            match crate::hub_forward::with_do_op_timeout(
                stub.fetch_with_request(preq),
                crate::hub_forward::FORWARD_OP_TIMEOUT_MS,
            )
            .await
            {
                Ok(mut resp) => classify_push_answer(&mut resp).await,
                Err(e) if crate::hub_forward::is_op_timeout(&e) => PushOutcome::TimedOut,
                Err(_) => PushOutcome::Failed,
            }
        }
        // On the host target there is no JS event loop to drive `Delay`; the push POLICY
        // (concurrency, timeout retry, budget) is pinned on `fan_out_with` with injected outcomes,
        // never a real hub fetch.
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (preq, stub);
            PushOutcome::Delivered
        }
    };
    let outcomes = fan_out_with(
        identities.len(),
        BROADCAST_FANOUT_CONCURRENCY,
        &now,
        deadline_ms,
        push,
    )
    .await;
    let t = FanOut::of(identities.len(), &outcomes);
    if t.timed_out > 0 || t.failed > 0 || t.skipped > 0 {
        console_log!(
            "broadcast {box_name}: fan-out {} subscriber(s) → delivered={} noSocket={} timedOut={} failed={} skipped={}",
            t.subscribers,
            t.delivered,
            t.no_socket,
            t.timed_out,
            t.failed,
            t.skipped
        );
    }
    t
}

/// Split a `/push` body into the producer's identity (`sender`, a compressed
/// pubkey hex) and the remaining `/sendMessage`-shaped JSON (re-serialized
/// without `sender`, so the reference validator sees exactly what an authed
/// client would have sent).
/// The boxes only OUR workers may write (through `/push` / `/broadcast`, bearer-gated):
/// the seat's durable server-event box and every public broadcast room.
pub(crate) fn is_first_party_box(name: &str) -> bool {
    name == EVENTS_BOX || name.starts_with("broadcast-")
}

/// The refusal an ordinary `/sendMessage` earns when its `messageBox` is first-party:
/// `(403, code, description)`; `None` for every other box (or an unparseable body,
/// which `validate_send_message` refuses on its own terms).
/// The refusal text for a first-party box (shared by the HTTP door and the hub's
/// live path); `None` for every other box.
pub(crate) fn first_party_box_reason(name: &str) -> Option<String> {
    is_first_party_box(name)
        .then(|| format!("message box '{name}' is first-party: only the service push may write it"))
}

pub(crate) fn first_party_box_refusal(
    body: &serde_json::Value,
) -> Option<(u16, &'static str, String)> {
    let message = body.get("message").unwrap_or(body);
    let name = message.get("messageBox").and_then(|v| v.as_str())?;
    first_party_box_reason(name).map(|reason| (403, "ERR_FIRST_PARTY_BOX", reason))
}

fn split_push_body(raw: &[u8], now_ms: u64) -> std::result::Result<(String, Vec<u8>), String> {
    let mut v: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| format!("push body is not JSON: {e}"))?;
    let obj = v
        .as_object_mut()
        .ok_or_else(|| "push body must be a JSON object".to_string())?;
    let sender = obj
        .remove("sender")
        .and_then(|s| s.as_str().map(|s| s.to_ascii_lowercase()))
        .ok_or_else(|| "push body needs a `sender` identity key".to_string())?;
    if !validation::is_valid_pubkey(&sender) {
        return Err("push `sender` must be a 33-byte compressed pubkey hex".to_string());
    }
    // `/sendMessage`'s validator wants `{ "message": { recipient, messageBox,
    // body, messageId } }`. A producer may send that exact shape, or the FLAT
    // `{ recipient, messageBox, body }` the first-party producers send — the
    // relay wraps it and mints the `messageId` it did not carry (a sha256 of
    // the sender, recipient, box, body and the millisecond: 64 hex, so the
    // client's acknowledge path accepts it as a stored id). Before this the
    // route answered ERR_MESSAGE_REQUIRED to every first-party push and not
    // one server event was ever stored (LOW, 2026-09-03).
    if obj.get("message").is_none() {
        let recipient = obj.remove("recipient");
        let message_box = obj.remove("messageBox");
        let body = obj.remove("body");
        let mut message = serde_json::Map::new();
        if let Some(r) = recipient {
            message.insert("recipient".into(), r);
        }
        if let Some(b) = message_box {
            message.insert("messageBox".into(), b);
        }
        if let Some(b) = body {
            message.insert("body".into(), b);
        }
        if let Some(id) = obj.remove("messageId") {
            message.insert("messageId".into(), id);
        } else {
            // One buffer, sender then message then clock, the bytes the
            // incremental hasher took in that order (bsv-rs hashes a slice).
            let mut seed = sender.as_bytes().to_vec();
            seed.extend(
                serde_json::to_vec(&serde_json::Value::Object(message.clone())).unwrap_or_default(),
            );
            seed.extend_from_slice(now_ms.to_string().as_bytes());
            message.insert(
                "messageId".into(),
                serde_json::Value::String(hex::encode(bsv_rs::primitives::sha256(&seed))),
            );
        }
        obj.insert("message".into(), serde_json::Value::Object(message));
    }
    let rest = serde_json::to_vec(&v).map_err(|e| format!("re-serialize failed: {e}"))?;
    Ok((sender, rest))
}

#[cfg(test)]
mod push_route_tests {
    use super::*;

    const SENDER: &str = "02aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";

    #[test]
    fn split_push_body_extracts_the_sender_and_leaves_a_pure_send_message_body() {
        let raw = format!(
            r#"{{"sender":"{}","recipient":"03ff","messageBox":"low_events","body":{{"kind":"case"}}}}"#,
            SENDER.to_ascii_uppercase()
        );
        let (sender, rest) = split_push_body(raw.as_bytes(), 1_700_000_000_000).unwrap();
        assert_eq!(sender, SENDER); // lower-cased
        let v: serde_json::Value = serde_json::from_slice(&rest).unwrap();
        assert!(v.get("sender").is_none());
        // The flat producer shape is wrapped into `/sendMessage`'s `message`
        // object, with a minted 64-hex messageId (a stored-id shape).
        assert_eq!(v["message"]["recipient"], "03ff");
        assert_eq!(v["message"]["messageBox"], "low_events");
        assert_eq!(v["message"]["body"]["kind"], "case");
        let id = v["message"]["messageId"].as_str().unwrap();
        assert_eq!(id.len(), 64);
        assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn a_wrapped_flat_push_passes_the_send_message_validator() {
        let raw = format!(
            r#"{{"sender":"{SENDER}","recipient":"{SENDER}","messageBox":"low_events","body":{{"kind":"pot"}}}}"#
        );
        let (_, rest) = split_push_body(raw.as_bytes(), 1_700_000_000_000).unwrap();
        assert!(
            validation::validate_send_message(&rest).is_ok(),
            "{}",
            String::from_utf8_lossy(&rest)
        );
    }

    #[test]
    fn split_push_body_passes_an_explicit_message_wrapper_through() {
        let raw = format!(
            r#"{{"sender":"{SENDER}","message":{{"recipient":"03ff","messageBox":"low_events","body":"x","messageId":"m1"}}}}"#
        );
        let (_, rest) = split_push_body(raw.as_bytes(), 1_700_000_000_000).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&rest).unwrap();
        assert_eq!(v["message"]["messageId"], "m1");
    }

    #[test]
    fn the_ordinary_send_route_refuses_the_first_party_boxes_and_nothing_else() {
        // the seat's server-event box: refused at the door (403), whatever the sender
        let forged = json!({ "recipient": "02aa", "messageBox": "low_events", "body": { "v": 1, "kind": "case", "status": "finalized_refuse" } });
        let r = first_party_box_refusal(&forged).expect("low_events is first-party");
        assert_eq!(r.0, 403);
        assert_eq!(r.1, "ERR_FIRST_PARTY_BOX");
        // the wrapped shape (`{"message": {...}}`) is judged the same
        let wrapped = json!({ "message": { "recipient": "02aa", "messageBox": "broadcast-low-pots", "body": "x" } });
        assert_eq!(first_party_box_refusal(&wrapped).map(|r| r.0), Some(403));
        // every other box passes to validation untouched
        for name in [
            "low_game_ab",
            "notifications",
            "inbox",
            "low_eventsx",
            "xbroadcast-low-pots",
        ] {
            let ok = json!({ "recipient": "02aa", "messageBox": name, "body": "x" });
            assert!(
                first_party_box_refusal(&ok).is_none(),
                "{name} is not first-party"
            );
        }
        // no box at all: not this gate's call (validation answers ERR_INVALID_MESSAGEBOX)
        assert!(first_party_box_refusal(&json!({ "recipient": "02aa", "body": "x" })).is_none());
        assert!(
            is_first_party_box(EVENTS_BOX)
                && is_first_party_box("broadcast-low-board")
                && !is_first_party_box("low_game_x")
        );
    }

    #[test]
    fn split_push_body_refuses_a_missing_or_malformed_sender_and_non_objects() {
        assert!(split_push_body(br#"{"recipient":"03ff"}"#, 1_700_000_000_000).is_err());
        assert!(split_push_body(
            br#"{"sender":"nothex","recipient":"03ff"}"#,
            1_700_000_000_000
        )
        .is_err());
        assert!(split_push_body(br#"[1,2]"#, 1_700_000_000_000).is_err());
        assert!(split_push_body(b"not json", 1_700_000_000_000).is_err());
    }

    // ---- bsv-low W-B (D10): the HTTP session lane -------------------------

    fn strip_ws(s: &str) -> String {
        s.chars().filter(|c| !c.is_whitespace()).collect()
    }

    /// A request carrying the session header is judged by the lane and
    /// NEVER reaches BRC-104 (`process_auth` lives inside the no-header arm);
    /// its answer is sealed under K; the preflight allows the lane's headers.
    #[test]
    fn a_session_request_never_reaches_brc104_and_its_answer_is_sealed() {
        let src = strip_ws(include_str!("lib.rs"));
        let handle = {
            let start = src
                .find("asyncfnhandle(req:Request,env:Env,ctx:Context)")
                .expect("handle");
            let end = src[start..]
                .find("structSessionLaneAuth{")
                .expect("its end")
                + start;
            &src[start..end]
        };
        let lane = handle
            .find("letlane=session_lane_auth(&mutreq,&env).await;")
            .expect("the lane ask");
        let brc104 = handle
            .find("relay_auth(req,&env,&auth_options)")
            .expect("BRC-104");
        assert!(lane < brc104, "the lane is asked first");
        let none_arm = handle
            .find("None=>{letauth_result=relay_auth(")
            .expect("BRC-104 only without the header");
        assert!(none_arm < brc104 + 1);
        assert_eq!(
            handle.matches("relay_auth(req,&env,&auth_options)").count(),
            1,
            "one BRC-104 call, inside the no-header arm"
        );
        assert!(
            handle.contains("Some(Err(refusal))=>returnOk(refusal),"),
            "a refusal answers at once"
        );
        assert!(handle
            .contains("(None,Some((key,h)))=>seal_session_lane_response(&body,status,&key,h),"));
        assert!(handle.contains("returnhandle_cors_preflight().map(with_session_lane_cors);"));
    }

    /// Every call of the BRC-31 layer names the relay's body bounds (one
    /// helper, `relay_auth`, called by the HTTP routes and the WebSocket
    /// upgrade), and the layer's 413 is answered as the relay's own.
    #[test]
    fn every_call_of_the_brc31_layer_names_the_relays_body_bounds() {
        let src = strip_ws(include_str!("lib.rs"));
        let code = &src[..src.find("#[cfg(test)]").expect("the tests")];
        assert_eq!(code.matches("process_auth_do(").count(), 0);
        assert_eq!(code.matches("process_auth_do_with_body_bounds(").count(), 1);
        assert!(code.contains("body_bounds::auth_body_bounds(),"));
        assert_eq!(
            code.matches("relay_auth(req,&env,&auth_options)").count(),
            1
        );
        assert_eq!(code.matches("relay_auth(req,env,auth_options)").count(), 1);
        assert!(code.contains("body_bounds::layer_refusal_answer(&route,413,&layer)"));
    }

    /// `/push`, `/session/attest` and `/broadcast` check the bearer before
    /// they read the body, and read it only through the bounded reader within
    /// the route's own figure.
    #[test]
    fn the_bearer_routes_check_the_bearer_before_the_body_within_their_figures() {
        let src = strip_ws(include_str!("lib.rs"));
        let code = &src[..src.find("#[cfg(test)]").expect("the tests")];
        for (route, next, figure) in [
            (
                "req.path()==\"/push\"",
                "req.path()==\"/session/attest\"",
                "crate::body_bounds::PUSH_BODY_BYTES",
            ),
            (
                "req.path()==\"/session/attest\"",
                "req.path()==\"/broadcast\"",
                "crate::body_bounds::ATTEST_BODY_BYTES",
            ),
            (
                "req.path()==\"/broadcast\"",
                "req.path()==\"/ws\"",
                "crate::body_bounds::BROADCAST_BODY_BYTES",
            ),
        ] {
            let start = code.find(route).expect(route);
            let end = code[start..].find(next).expect(next) + start;
            let seg = &code[start..end];
            let bearer = seg
                .find("if!crate::session_lane::bearer_matches(&got,&expected){returnResponse::error(\"unauthorized\",401);}")
                .expect("the bearer check");
            let read = seg.find("read_bearer_body(&mutreq,").expect("the read");
            assert!(bearer < read, "{route}: the bearer before the body");
            assert!(seg[read..].contains(figure), "{route}: {figure}");
            for unbounded in ["req.json()", "req.bytes()", "req.text()"] {
                assert!(!seg.contains(unbounded), "{route}: {unbounded}");
            }
        }
        assert!(code.contains("crate::body_bounds::read_bearer_route_body("));
    }

    /// The polling POST reads its batch through its bounded reader and
    /// answers a refusal in the transport's plain text; nothing in the
    /// Worker's routes reads a request's body whole.
    #[test]
    fn the_polling_post_reads_its_batch_under_its_figures() {
        let src = strip_ws(include_str!("lib.rs"));
        let code = &src[..src.find("#[cfg(test)]").expect("the tests")];
        let start = code
            .find("asyncfnroute_socketio_request(")
            .expect("the route");
        let end = code[start..]
            .find("pub(crate)constLOBBY_BROADCAST_BOX")
            .expect("its end")
            + start;
        let route = &code[start..end];
        let read = route
            .find("crate::body_bounds::read_polling_post_body(")
            .expect("the bounded read");
        let handled = route
            .find("socketio_worker::handle_polling_post(&body,")
            .expect("the batch handled");
        assert!(
            read < handled,
            "read under its figures before it is handled"
        );
        assert!(route.contains("returnpolling_body_refusal(&refusal);"));
        for unbounded in ["req.json()", "req.bytes()", "req.text()"] {
            assert_eq!(code.matches(unbounded).count(), 0, "{unbounded}");
        }
    }

    /// The lane reads the body through its bounded reader, never whole.
    #[test]
    fn the_lane_reads_its_body_under_its_figures() {
        let src = strip_ws(include_str!("lib.rs"));
        let start = src.find("asyncfnsession_lane_auth(").expect("the lane");
        let end = src[start..]
            .find("fnsession_lane_refusal(")
            .expect("its end")
            + start;
        let lane = &src[start..end];
        assert!(!lane.contains("req.bytes()"));
        assert!(lane.contains("crate::body_bounds::read_session_lane_body("));
        assert!(lane.contains("returnSome(Err(session_lane_body_refusal(&route,&refusal)));"));
        let read = lane.find("read_session_lane_body(").unwrap();
        let ask = lane.find("/internal/session-verify").unwrap();
        assert!(read < ask, "the body is bounded before the hub is asked");
    }

    /// The lane asks the identity's hub with the body's DIGEST (never the
    /// body), refuses when the hub's identity is not the one named, and
    /// answers 503 (not a refusal) when the hub could not be asked.
    #[test]
    fn the_lane_ships_the_digest_binds_the_identity_and_tells_a_hub_fault_apart() {
        let src = strip_ws(include_str!("lib.rs"));
        let body = {
            let start = src.find("asyncfnsession_lane_auth(").expect("the lane");
            let end = src[start..]
                .find("fnsession_lane_refusal(")
                .expect("its end")
                + start;
            &src[start..end]
        };
        assert!(body.contains("\"bodySha256\":hex::encode(digest),"));
        assert!(
            !body.contains("\"body\":body"),
            "the body never travels to the hub"
        );
        assert!(body.contains("ifkey.is_empty()||verified!=identity{"));
        assert!(body.contains("session_lane_refusal(\"hub-unavailable\",503)"));
        assert!(
            body.contains("with_do_op_timeout("),
            "the hub ask is bounded"
        );
        let seal = {
            let start = src.find("fnseal_session_lane_response(").expect("the seal");
            let end = src[start..]
                .find("fnwith_session_lane_cors(")
                .expect("its end")
                + start;
            &src[start..end]
        };
        assert!(seal.contains("lane::response_mac(key,h,&text)"));
        assert!(seal.contains("headers.set(lane::SESSION_COUNTER_HEADER,&h.to_string())?;"));
        assert!(seal.contains("headers.set(lane::SESSION_MAC_HEADER,&mac)?;"));
    }
}

#[cfg(test)]
mod presence_route_tests {
    use super::*;
    use crate::presence::{
        classify_hub_answer, presence_retry_after, presence_trace_reason, read_presence, HubAnswer,
        HubVerdict, PresenceHop, PresenceHub, PRESENCE_RETRY_AFTER_SECS,
    };
    use crate::presence_counters::{count_presence_verdict, PresenceCounters, PresenceReason};
    use crate::routes::send_message::test_hub::block_on;
    use bsv_rs::primitives::sha256;

    fn answered(
        present: Option<bool>,
        last_seen_ms: Option<u64>,
        rejoin_deadline_ms: Option<u64>,
    ) -> PresenceRead {
        PresenceRead::Answered {
            present,
            last_seen_ms,
            rejoin_deadline_ms,
        }
    }

    fn fault(hop: PresenceHop) -> PresenceRead {
        PresenceRead::HubFault {
            hop,
            hub_status: (hop == PresenceHop::Status).then_some(500),
        }
    }

    /// A hub behind the seam that hands back one fixed answer.
    struct StubHub(HubAnswer);

    impl PresenceHub for StubHub {
        async fn ask(&self, _owner: &str, _room: &str) -> HubAnswer {
            self.0.clone()
        }
    }

    /// The route's pure tail over a stub hub: the read, the counter, the
    /// response, and the `Retry-After` `handle` sets.
    fn route_over(
        hub: StubHub,
        counters: &PresenceCounters,
    ) -> (serde_json::Value, u16, Option<&'static str>) {
        let verdict = block_on(read_presence(&hub, "03aa", "03aa-inbox"));
        count_presence_verdict(counters, &verdict);
        let (body, status) = presence_route_response("03aa-inbox", &PresenceRead::from(&verdict));
        let retry = presence_retry_after(&body, status);
        (body, status, retry)
    }

    /// Every hop of (b) as the hub's leg would hand it back.
    fn hop_answers() -> Vec<(PresenceHop, HubAnswer)> {
        vec![
            (
                PresenceHop::Namespace,
                Err((PresenceHop::Namespace, "binding missing".into())),
            ),
            (
                PresenceHop::Stub,
                Err((PresenceHop::Stub, "id_from_name failed".into())),
            ),
            (
                PresenceHop::Fetch,
                Err((
                    PresenceHop::Fetch,
                    "Durable Object is overloaded. Too many requests queued.".into(),
                )),
            ),
            (
                PresenceHop::Status,
                Ok((500, Ok(json!({ "present": true })))),
            ),
            (
                PresenceHop::Body,
                Ok((200, Err("expected value at line 1 column 1".into()))),
            ),
            (
                PresenceHop::Present,
                Ok((200, Ok(json!({ "present": "yes" })))),
            ),
        ]
    }

    #[test]
    fn presence_route_omits_last_seen_when_unset() {
        // Advisory contract at the public edge: an absent heartbeat
        // OMITS `lastSeenMs` (never 0/null) and never affects `present`.
        let (body, status) =
            presence_route_response("03aa-inbox", &answered(Some(true), None, None));
        assert_eq!(status, 200);
        assert_eq!(body["status"], "success");
        assert_eq!(body["room"], "03aa-inbox");
        assert_eq!(body["present"], json!(true));
        assert!(body.get("lastSeenMs").is_none(), "got: {body}");
        assert!(body.get("rejoinDeadlineMs").is_none(), "got: {body}");
    }

    #[test]
    fn presence_route_threads_last_seen_when_set() {
        let (body, status) = presence_route_response(
            "03aa-inbox",
            &answered(Some(false), Some(1_700_000_000_123), None),
        );
        assert_eq!(status, 200);
        assert_eq!(body["present"], json!(false));
        assert_eq!(body["lastSeenMs"], json!(1_700_000_000_123u64));
        assert!(body.get("rejoinDeadlineMs").is_none());
    }

    #[test]
    fn presence_route_threads_rejoin_deadline_when_set() {
        let (body, _) = presence_route_response(
            "03aa-inbox",
            &answered(Some(true), None, Some(1_700_000_060_000)),
        );
        assert_eq!(body["present"], json!(true));
        assert_eq!(body["rejoinDeadlineMs"], json!(1_700_000_060_000u64));
        assert!(body.get("lastSeenMs").is_none(), "got: {body}");
    }

    /// #313 H1, kept: a hub fault must not be spelled like an absence. No
    /// `present` key exists to be misread, the status is a 5xx, and since
    /// 0.8.2 the body names the hop.
    #[test]
    fn hub_fault_carries_no_present_key_and_a_503() {
        for hop in PresenceHop::ALL {
            let (body, status) = presence_route_response("03aa-inbox", &fault(hop));
            assert_eq!(status, 503, "a hub fault is not a successful read");
            assert!(body.get("present").is_none(), "got: {body}");
            assert_eq!(body["status"], "error");
            assert_eq!(body["code"], "ERR_PRESENCE_UNAVAILABLE");
            assert_eq!(body["hop"], hop.as_str());
            assert_eq!(body["room"], "03aa-inbox");
            assert_eq!(
                body.get("hubStatus").is_some(),
                hop == PresenceHop::Status,
                "hubStatus rides the status hop only: {body}"
            );
        }
    }

    /// The states are DISTINGUISHABLE on the wire: a genuine absence, the
    /// hub's undecided answer and a fault share no (status, present) pair.
    #[test]
    fn absence_undecided_and_fault_are_distinguishable() {
        let (absent, absent_status) =
            presence_route_response("03aa-inbox", &answered(Some(false), None, None));
        let (undecided, undecided_status) =
            presence_route_response("03aa-inbox", &answered(None, None, None));
        let (fault_body, fault_status) =
            presence_route_response("03aa-inbox", &fault(PresenceHop::Fetch));
        assert_eq!(absent_status, 200);
        assert_eq!(undecided_status, 200);
        assert_ne!(absent_status, fault_status);
        assert_eq!(absent["present"], json!(false));
        assert_eq!(undecided["present"], serde_json::Value::Null);
        assert!(
            undecided.as_object().unwrap().contains_key("present"),
            "the undecided answer carries `present: null`, not a missing key"
        );
        assert!(fault_body.get("present").is_none());
    }

    /// Message box #20 (d): the hub's 200 `{"present": null}` is its own
    /// answer, a 200 `present: null` under `presenceWire: 2`, never
    /// `ERR_PRESENCE_UNAVAILABLE`, and it carries no `Retry-After`.
    #[test]
    fn a_hub_answering_null_is_a_200_null_never_unavailable() {
        let counters = PresenceCounters::new();
        let hub = StubHub(Ok((
            200,
            Ok(json!({ "room": "03aa-inbox", "present": null })),
        )));
        let (body, status, retry) = route_over(hub, &counters);
        assert_eq!(status, 200, "got: {body}");
        assert_ne!(body["code"], "ERR_PRESENCE_UNAVAILABLE");
        assert_eq!(body["status"], "success");
        assert_eq!(body["present"], serde_json::Value::Null);
        assert_eq!(body["presenceWire"], json!(2));
        assert_eq!(retry, None);
        assert_eq!(presence_trace_reason(&body, status), Some("null"));
        assert_eq!(counters.get(PresenceReason::Null), 1);
        for hop in PresenceHop::ALL {
            assert_eq!(counters.get(PresenceReason::Hop(hop)), 0);
        }
    }

    /// The hub's `null` with its last-seen stamp keeps the stamp.
    #[test]
    fn a_hub_null_threads_its_last_seen() {
        let counters = PresenceCounters::new();
        let hub = StubHub(Ok((
            200,
            Ok(json!({ "present": null, "lastSeenMs": 1_700_000_000_123u64 })),
        )));
        let (body, status, _) = route_over(hub, &counters);
        assert_eq!(status, 200);
        assert_eq!(body["lastSeenMs"], json!(1_700_000_000_123u64));
    }

    /// The hub's decided answers are 200s as before, under `presenceWire: 2`,
    /// with no `reason=` and no counter.
    #[test]
    fn the_hubs_booleans_stay_answers_under_wire_2() {
        for present in [true, false] {
            let counters = PresenceCounters::new();
            let hub = StubHub(Ok((200, Ok(json!({ "present": present })))));
            let (body, status, retry) = route_over(hub, &counters);
            assert_eq!(status, 200);
            assert_eq!(body["present"], json!(present));
            assert_eq!(body["presenceWire"], json!(2));
            assert_eq!(retry, None);
            assert_eq!(presence_trace_reason(&body, status), None);
            assert_eq!(counters.get(PresenceReason::Null), 0);
        }
    }

    /// Message box #20 (b): each hop that fails is its own 503, naming the
    /// hop, with the `Retry-After`, the `reason=` of its `TRACE_LAT` line, one
    /// `TRACE_PRESENCE` line, and its own counter.
    #[test]
    fn each_hop_is_its_named_503_with_retry_after_and_its_counter() {
        let counters = PresenceCounters::new();
        for (n, (hop, answer)) in hop_answers().into_iter().enumerate() {
            let verdict = classify_hub_answer(answer.clone());
            let mut lines = Vec::new();
            crate::presence::log_presence_verdict(&verdict, "03aa-inbox", |l| lines.push(l));
            assert_eq!(lines.len(), 1, "one log line per fault");
            assert!(
                lines[0].starts_with(&format!("TRACE_PRESENCE hop={} err=", hop.as_str())),
                "{}",
                lines[0]
            );
            assert!(lines[0].ends_with(" room=03aa-inbox"), "{}", lines[0]);
            let (body, status, retry) = route_over(StubHub(answer), &counters);
            assert_eq!(status, 503, "hop {hop:?}: {body}");
            assert_eq!(body["code"], "ERR_PRESENCE_UNAVAILABLE");
            assert_eq!(body["hop"], hop.as_str());
            assert_eq!(retry, Some(PRESENCE_RETRY_AFTER_SECS));
            assert_eq!(presence_trace_reason(&body, status), Some(hop.as_str()));
            assert_eq!(counters.get(PresenceReason::Hop(hop)), 1);
            let total: u64 = PresenceHop::ALL
                .iter()
                .map(|h| counters.get(PresenceReason::Hop(*h)))
                .sum();
            assert_eq!(total, n as u64 + 1, "only this hop's counter moved");
        }
        assert_eq!(counters.get(PresenceReason::Null), 0);
    }

    /// The status is read before the body: a non-200 whose body says
    /// `present: true` is the `status` hop, its code on the answer.
    #[test]
    fn the_hubs_status_is_read_before_its_body() {
        let v = classify_hub_answer(Ok((503, Ok(json!({ "present": true })))));
        assert_eq!(
            v,
            HubVerdict::Fault {
                hop: PresenceHop::Status,
                hub_status: Some(503),
                err: "hub status 503".into()
            }
        );
        let (body, _) = presence_route_response("03aa-inbox", &PresenceRead::from(&v));
        assert_eq!(body["hubStatus"], json!(503));
        // A missing `present` is the `present` hop, not an undecided answer.
        let v = classify_hub_answer(Ok((200, Ok(json!({ "room": "03aa-inbox" })))));
        assert!(matches!(
            v,
            HubVerdict::Fault {
                hop: PresenceHop::Present,
                ..
            }
        ));
    }

    /// Message box #20 (e): the health figure names every reason, the
    /// session lane's `hub-unavailable` among them, and its scope.
    #[test]
    fn the_health_figure_counts_per_reason_in_its_isolate() {
        let counters = PresenceCounters::new();
        counters.mark_start(1_700_000_000_000);
        counters.mark_start(1_800_000_000_000);
        counters.count(PresenceReason::HubUnavailable);
        counters.count(PresenceReason::HubUnavailable);
        counters.count(PresenceReason::Null);
        counters.count(PresenceReason::Hop(PresenceHop::Fetch));
        let h = counters.health_json();
        assert_eq!(h["scope"], "isolate");
        assert_eq!(
            h["sinceMs"],
            json!(1_700_000_000_000u64),
            "the first mark holds"
        );
        let counts = h["counts"].as_object().unwrap();
        let mut names: Vec<&str> = counts.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "body",
                "fetch",
                "hubUnavailable",
                "namespace",
                "null",
                "present",
                "status",
                "stub"
            ]
        );
        assert_eq!(counts["hubUnavailable"], json!(2));
        assert_eq!(counts["null"], json!(1));
        assert_eq!(counts["fetch"], json!(1));
        assert_eq!(counts["status"], json!(0));
    }

    /// The `reason=` field is the presence route's only: a send's 503 or
    /// another route's 200 names none.
    #[test]
    fn the_trace_reason_reads_only_presence_answers() {
        let d1 = json!({ "status": "error", "code": "ERR_D1_UNAVAILABLE" });
        assert_eq!(presence_trace_reason(&d1, 503), None);
        assert_eq!(presence_retry_after(&d1, 503), None);
        let ok = json!({ "status": "success" });
        assert_eq!(presence_trace_reason(&ok, 200), None);
    }

    // -- the CROSS-REPO agreement pins (#313, epoch Rule 16) ------------------
    //
    // `tests/fixtures/presence-wire-v1.json` is the record of v1 (bsv-low
    // `app/src/lib/fixtures/` holds a byte-identical copy); its bytes stay
    // pinned. `presence-wire-v2.json` is the agreement from 0.8.2: THIS test
    // drives the REAL producer through every case and asserts the emitted
    // (status, body, Retry-After) equals the fixture's; the client's test
    // drives the SAME bytes through its real consumer. Each sha256 is asserted
    // in both repos once the client takes the file.
    const PRESENCE_WIRE_V1_SHA256: &str =
        "471c19a3b347a508b794699c5ff21c621427b06805ca81751bf4f527460937f5";
    const PRESENCE_WIRE_V1: &str = include_str!("../tests/fixtures/presence-wire-v1.json");
    const PRESENCE_WIRE_V2_SHA256: &str =
        "73bda74a62df89aa10299f2c500434469c152821dc9802c68faf3fb2d8914640";
    const PRESENCE_WIRE_V2: &str = include_str!("../tests/fixtures/presence-wire-v2.json");

    #[test]
    fn presence_wire_fixtures_are_the_pinned_bytes() {
        assert_eq!(
            hex::encode(sha256(PRESENCE_WIRE_V1.as_bytes())),
            PRESENCE_WIRE_V1_SHA256,
            "presence-wire-v1.json is the record of v1 and never changes"
        );
        assert_eq!(
            hex::encode(sha256(PRESENCE_WIRE_V2.as_bytes())),
            PRESENCE_WIRE_V2_SHA256,
            "presence-wire-v2.json changed. This file is a CROSS-REPO agreement: \
             update bsv-low's copy to the identical bytes and the constant in \
             BOTH repos' tests, or the two sides have silently diverged."
        );
    }

    /// v1's record: this relay no longer emits its answers (they say
    /// `presenceWire: 1`), and the one change between the versions is the
    /// marker, `null`, and the fault's hop.
    #[test]
    fn this_relay_no_longer_emits_the_v1_answers() {
        let fixture: serde_json::Value = serde_json::from_str(PRESENCE_WIRE_V1).unwrap();
        for case in fixture["cases"].as_array().unwrap() {
            if case["status"] == 200 && case["body"].get("presenceWire").is_some() {
                assert_eq!(case["body"]["presenceWire"], json!(1));
            }
        }
        assert_eq!(PRESENCE_WIRE_VERSION, 2);
    }

    #[test]
    fn real_producer_emits_the_v2_fixture_bytes_for_every_case() {
        let fixture: serde_json::Value = serde_json::from_str(PRESENCE_WIRE_V2).unwrap();
        let cases = fixture["cases"].as_array().expect("cases[]");
        let default_room = fixture["room"].as_str().expect("room");
        let (mut saw_null, mut saw_hops, mut saw_legacy) = (false, 0, false);
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let p = &case["producer"];
            let room = p
                .get("room")
                .and_then(|v| v.as_str())
                .unwrap_or(default_room);
            let (body, status) = match p["kind"].as_str().unwrap() {
                "answered" => {
                    let present = p["present"].as_bool();
                    saw_null |= present.is_none();
                    presence_route_response(
                        room,
                        &answered(
                            present,
                            p.get("lastSeenMs").and_then(|v| v.as_u64()),
                            p.get("rejoinDeadlineMs").and_then(|v| v.as_u64()),
                        ),
                    )
                }
                "hub-fault" => {
                    saw_hops += 1;
                    let hop = PresenceHop::ALL
                        .into_iter()
                        .find(|h| p["hop"] == h.as_str())
                        .expect("a named hop");
                    presence_route_response(
                        room,
                        &PresenceRead::HubFault {
                            hop,
                            hub_status: p
                                .get("hubStatus")
                                .and_then(|v| v.as_u64())
                                .map(|s| s as u16),
                        },
                    )
                }
                "invalid-room" => presence_invalid_room_response(),
                // Shapes this relay must NEVER emit: the pre-#313 unmarked
                // `present:false` and a v1 relay's answer. The client keeps
                // them (version skew); here the assertion is the mirror.
                "never-emitted-by-this-relay" => {
                    saw_legacy = true;
                    for read in [
                        answered(Some(false), None, None),
                        answered(Some(true), None, None),
                        answered(None, None, None),
                        fault(PresenceHop::Fetch),
                    ] {
                        let (emitted, _) = presence_route_response(room, &read);
                        assert_ne!(emitted, case["body"], "case {name} is unreachable here");
                    }
                    continue;
                }
                other => panic!("unknown producer kind {other} in case {name}"),
            };
            assert_eq!(
                status,
                case["status"].as_u64().unwrap() as u16,
                "status mismatch for case {name}"
            );
            assert_eq!(body, case["body"], "body mismatch for case {name}");
            assert_eq!(
                presence_retry_after(&body, status).map(serde_json::Value::from),
                Some(case["retryAfter"].clone()).filter(|v| !v.is_null()),
                "Retry-After mismatch for case {name}"
            );
        }
        assert!(saw_null, "the fixture must keep the hub's null answer");
        assert_eq!(saw_hops, 6, "the fixture must keep one fault per hop");
        assert!(saw_legacy, "the fixture must keep the version-skew cases");
    }

    /// The marker rides the ANSWER only, `null` included. A fault body
    /// carrying it would let a client believe a fabricated read was a real one.
    #[test]
    fn the_wire_marker_rides_answers_only() {
        for present in [Some(true), Some(false), None] {
            let (answer, _) = presence_route_response("03aa-inbox", &answered(present, None, None));
            assert_eq!(answer["presenceWire"], json!(PRESENCE_WIRE_VERSION));
        }
        for hop in PresenceHop::ALL {
            let (fault_body, _) = presence_route_response("03aa-inbox", &fault(hop));
            assert!(fault_body.get("presenceWire").is_none(), "{fault_body}");
        }
        let (invalid, _) = presence_invalid_room_response();
        assert!(invalid.get("presenceWire").is_none());
    }
}

#[cfg(test)]
mod low_event_tests {
    use super::*;

    const OWNER: &str = "02d09d2feb33d5a17f426fd3d0c5c1a45c87961ece4c095fd111d37c7b2b0b4090";
    const PEER: &str = "03e2328ddc8372a78e9d8d17e7640e15e0909ee67db07a75ef0b6add2455bf7509";
    const GID: &str = "1a3f5099ce9c7bb1751339a9ff5933f56921278eb3228e0b00992b98b1747a55";

    #[test]
    fn a_waiting_hosts_lobby_room_is_recognised_and_nothing_else_is() {
        assert!(is_lobby_room(&format!("{OWNER}-low_lobby_{GID}")));
        assert!(!is_lobby_room(&format!("{OWNER}-low_game_{GID}")));
        assert!(!is_lobby_room(&format!("{OWNER}-low_lobby_{GID}_ack"))); // the joiner's ack box is not a waiting host
        assert!(!is_lobby_room("not-a-room"));
        assert!(!is_lobby_room(&format!("{OWNER}-")));
        assert!(!is_lobby_room(&format!("deadbeef-low_lobby_{GID}")));
    }

    #[test]
    fn the_lobby_departure_body_is_the_app_layer_lobby_envelope_with_a_host_left_change() {
        let room = format!("{OWNER}-low_lobby_{GID}");
        let body =
            lobby_departure_body(&room, OWNER, 1_700_000_000_000).expect("a lobby room fans out");
        assert_eq!(body["kind"], "lobby");
        assert_eq!(body["at"], 1_700_000_000_000u64);
        assert_eq!(body["changes"][0]["kind"], "host-left");
        assert_eq!(body["changes"][0]["hostIdentity"], OWNER);
        assert_eq!(body["changes"][0]["gameId"], GID);
        assert_eq!(body["changes"][0]["room"], room);
        // a game room never produces a lobby departure
        assert!(lobby_departure_body(&format!("{OWNER}-low_game_{GID}"), OWNER, 1).is_none());
        assert!(lobby_departure_body(&format!("{OWNER}-low_lobby_"), OWNER, 1).is_none());
    }

    #[test]
    fn the_ladder_event_is_a_first_party_push_into_the_peers_low_events_box() {
        let room = format!("{OWNER}-low_game_{GID}");
        let raw = ladder_event_push_body(OWNER, PEER, &room, 1_788_571_413_228, 1_788_571_393_000)
            .expect("a game room files a ladder event");
        let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["sender"], OWNER);
        assert_eq!(v["recipient"], PEER);
        assert_eq!(v["messageBox"], EVENTS_BOX);
        assert_eq!(v["body"]["v"], 1);
        assert_eq!(v["body"]["kind"], "ladder");
        assert_eq!(v["body"]["gameId"], GID);
        assert_eq!(v["body"]["stayer"], OWNER);
        assert_eq!(v["body"]["deadlineMs"], 1_788_571_413_228u64);
        // …and the /push splitter accepts it exactly as a first-party producer's body
        let (sender, send_body) = split_push_body(&raw, 1_788_571_393_000).expect("push shape");
        assert_eq!(sender, OWNER);
        let sb: serde_json::Value = serde_json::from_slice(&send_body).unwrap();
        assert_eq!(sb["message"]["recipient"], PEER);
        assert_eq!(sb["message"]["messageBox"], EVENTS_BOX);
        assert_eq!(sb["message"]["body"]["kind"], "ladder");
        assert!(sb["message"]["messageId"]
            .as_str()
            .is_some_and(|m| m.len() == 64));
    }

    #[test]
    fn the_ladder_event_refuses_a_lobby_room_a_foreign_owner_a_self_peer_and_a_bad_gid() {
        assert!(
            ladder_event_push_body(OWNER, PEER, &format!("{OWNER}-low_lobby_{GID}"), 1, 1)
                .is_none()
        );
        assert!(
            ladder_event_push_body(PEER, PEER, &format!("{OWNER}-low_game_{GID}"), 1, 1).is_none()
        );
        assert!(
            ladder_event_push_body(OWNER, OWNER, &format!("{OWNER}-low_game_{GID}"), 1, 1)
                .is_none()
        );
        assert!(
            ladder_event_push_body(OWNER, PEER, &format!("{OWNER}-low_game_abcd"), 1, 1).is_none()
        );
        assert!(
            ladder_event_push_body(OWNER, "nope", &format!("{OWNER}-low_game_{GID}"), 1, 1)
                .is_none()
        );
    }
}

/// bsv-low #443 step 4: the shape a door's attest body must have before the
/// hub is asked — the hub's verify body verbatim (`id`, `identity`, `h`,
/// `method`, `path`, `bodySha256`, `mac`), every string bounded. PURE.
pub fn session_attest_body_ok(body: &serde_json::Value) -> bool {
    let s = |k: &str, max: usize| -> bool {
        body.get(k)
            .and_then(|v| v.as_str())
            .map(|v| !v.is_empty() && v.len() <= max)
            .unwrap_or(false)
    };
    let hex_n = |k: &str, n: usize| -> bool {
        body.get(k)
            .and_then(|v| v.as_str())
            .map(|v| v.len() == n && v.bytes().all(|b| b.is_ascii_hexdigit()))
            .unwrap_or(false)
    };
    hex_n("id", 64)
        && hex_n("identity", 66)
        && s("method", 8)
        && s("path", 2048)
        && s("bodySha256", 64)
        && s("mac", 64)
        && body.get("h").and_then(|v| v.as_u64()).is_some()
}

#[cfg(test)]
mod session_attest_tests {
    use super::session_attest_body_ok;
    use serde_json::json;

    #[test]
    fn the_attest_body_is_the_hub_verify_body_verbatim_and_bounded() {
        let good = json!({"id": "ab".repeat(32), "identity": "02".to_string() + &"cd".repeat(32), "h": 7, "method": "POST", "path": "/lane/attest", "bodySha256": "ef".repeat(32), "mac": "01".repeat(32)});
        assert!(session_attest_body_ok(&good));
        for k in ["id", "identity", "h", "method", "path", "bodySha256", "mac"] {
            let mut b = good.clone();
            b.as_object_mut().unwrap().remove(k);
            assert!(!session_attest_body_ok(&b), "{k} is required");
        }
        let mut long = good.clone();
        long["path"] = json!("/".repeat(2049));
        assert!(!session_attest_body_ok(&long), "bounded");
        let mut bad_h = good.clone();
        bad_h["h"] = json!("7");
        assert!(!session_attest_body_ok(&bad_h), "h is a number");
        // N2: the identity names the hub DO; exactly 66 hex, the id exactly 64.
        for (k, n) in [("identity", 66), ("id", 64)] {
            let mut short = good.clone();
            short[k] = json!("ab".repeat(n / 2 - 1));
            assert!(!session_attest_body_ok(&short), "{k} is exactly {n}");
            let mut nothex = good.clone();
            nothex[k] = json!("zz".repeat(n / 2));
            assert!(!session_attest_body_ok(&nothex), "{k} is hex");
        }
    }

    /// Structural: the route is bearer-gated exactly like `/push`, forwards to
    /// the identity's hub `/internal/session-verify`, and never answers the key.
    #[test]
    fn the_attest_route_is_bearer_gated_forwards_to_the_hub_and_never_leaks_the_key() {
        let src = include_str!("lib.rs");
        let start = src
            .find("req.path() == \"/session/attest\"")
            .expect("the route");
        let end = src[start..]
            .find("req.path() == \"/broadcast\"")
            .expect("the next route")
            + start;
        let route = &src[start..end];
        assert!(
            route.contains(".secret(\"BROADCAST_TOKEN\")"),
            "bearer-gated like /push"
        );
        assert!(
            route.contains("session_attest_body_ok(&body)"),
            "the body is checked before the hub is asked"
        );
        assert!(
            route.contains("https://do.local/internal/session-verify"),
            "the hub's verify"
        );
        assert!(!route.contains("\"key\""), "the key never leaves the relay");
        assert!(
            route.contains("hub-unavailable") && route.contains("with_status(503)"),
            "a dead hub is 503, never a refusal"
        );
    }
}

/// bsv-low #668: the `/broadcast` fan-out is BOUNDED-CONCURRENT with a per-push timeout, a one-shot
/// retry of the timed-out pushes and a whole-fan-out wall budget. These pin the pure policy
/// ([`fan_out_with`], host-drivable) and the source shape; the real hub fetch is wasm-only.
#[cfg(test)]
mod fanout_668_tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::future::Future;
    use std::pin::Pin;
    use std::rc::Rc;
    use std::task::{Context, Poll};

    /// A push future that resolves only on its `polls_needed`-th poll, recording its completion
    /// order. Between polls it self-wakes so the executor re-polls it. Lets a host test distinguish
    /// a CONCURRENT driver (every window future polled each round) from a SEQUENTIAL one (each
    /// awaited to completion before the next starts).
    struct Counted {
        idx: usize,
        polls_needed: u32,
        polled: u32,
        outcome: PushOutcome,
        completed: Rc<RefCell<Vec<usize>>>,
    }
    impl Future for Counted {
        type Output = PushOutcome;
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<PushOutcome> {
            self.polled += 1;
            if self.polled >= self.polls_needed {
                let idx = self.idx;
                self.completed.borrow_mut().push(idx);
                Poll::Ready(self.outcome)
            } else {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }

    // RED on a SEQUENTIAL loop (`for identity { stub.fetch().await }`): there, a cold subscriber
    // (index 0, three polls to resolve) would be awaited to completion BEFORE the others start, so
    // the others would finish AFTER it. Under the bounded-concurrent driver every push of the
    // window is in flight at once, so the fast ones (one poll) finish while the slow one is still
    // pending: the slow one completes LAST and never stalled them.
    #[tokio::test]
    async fn a_slow_push_does_not_stall_the_window() {
        let completed = Rc::new(RefCell::new(Vec::new()));
        let c = completed.clone();
        let out = fan_out_with(3, 32, &|| 0, u64::MAX, move |i, _attempt| Counted {
            idx: i,
            polls_needed: if i == 0 { 3 } else { 1 },
            polled: 0,
            outcome: PushOutcome::Delivered,
            completed: c.clone(),
        })
        .await;
        assert_eq!(
            out,
            vec![PushOutcome::Delivered; 3],
            "every subscriber is delivered despite the slow one"
        );
        let order = completed.borrow().clone();
        assert_eq!(order.len(), 3);
        assert_eq!(
            order.last(),
            Some(&0),
            "the slow push (index 0) completes LAST — the fast ones were not awaited behind it"
        );
        assert!(
            order[..2].contains(&1) && order[..2].contains(&2),
            "the two fast pushes completed before the slow one"
        );
    }

    // The per-push timeout is retried ONCE: a cold DO (index 1) times out on attempt 0 and a fresh
    // subrequest (attempt 1) lands; a push that never answers stays TimedOut; a delivered push is
    // never retried; and the timed-out one never changed the others' outcomes.
    #[tokio::test]
    async fn a_timed_out_push_is_retried_once_within_budget() {
        let calls: Rc<Vec<Cell<u32>>> = Rc::new((0..3).map(|_| Cell::new(0)).collect());
        let c = calls.clone();
        let out = fan_out_with(3, 32, &|| 0, u64::MAX, move |i, attempt| {
            c[i].set(c[i].get() + 1);
            async move {
                match i {
                    // the cold DO: a timeout the first time, a warm instance on the retry.
                    1 if attempt == 0 => PushOutcome::TimedOut,
                    1 => PushOutcome::Delivered,
                    // index 2 is cold for good: it stays timed out after the one retry.
                    2 => PushOutcome::TimedOut,
                    _ => PushOutcome::Delivered,
                }
            }
        })
        .await;
        assert_eq!(out[0], PushOutcome::Delivered, "fast push, untouched");
        assert_eq!(out[1], PushOutcome::Delivered, "recovered on the one retry");
        assert_eq!(out[2], PushOutcome::TimedOut, "still cold after the retry");
        assert_eq!(calls[0].get(), 1, "a delivered push is never retried");
        assert_eq!(calls[1].get(), 2, "the recovered push was pushed twice");
        assert_eq!(
            calls[2].get(),
            2,
            "the stubborn timeout was retried once, then reported"
        );
    }

    // LOW-1 (lens fold): the one retry can DOUBLE-EMIT, and only client idempotency absorbs it. A
    // cold push whose first attempt LANDED on the hub but was dropped by the per-push bound is
    // recorded `TimedOut` and retried; `/internal/push` is emit-only (no `messageId` dedup), so the
    // live socket sees the same frame TWICE. This pins the constraint recorded at `fan_out_broadcast`
    // and the retry: two server emits, one effective delivery once a client dedups on the message id.
    #[tokio::test]
    async fn the_retry_can_double_emit_and_only_client_dedup_absorbs_it() {
        // The hub's live-socket emit log: a push that REACHES the hub appends the frame's id, dedup
        // or not. The first attempt lands AND times out (the bound dropped the answer, not the emit).
        let emits: Rc<RefCell<Vec<&'static str>>> = Rc::new(RefCell::new(Vec::new()));
        let e = emits.clone();
        let out = fan_out_with(1, 32, &|| 0, u64::MAX, move |_i, attempt| {
            let e = e.clone();
            async move {
                e.borrow_mut().push("bcast-1");
                if attempt == 0 {
                    PushOutcome::TimedOut
                } else {
                    PushOutcome::Delivered
                }
            }
        })
        .await;
        assert_eq!(out[0], PushOutcome::Delivered, "recovered on the one retry");
        assert_eq!(
            emits.borrow().len(),
            2,
            "the frame reached the socket TWICE: no server dedup on /internal/push"
        );
        let seen: std::collections::HashSet<&str> = emits.borrow().iter().copied().collect();
        assert_eq!(
            seen.len(),
            1,
            "a client dedup on the message id collapses the double-emit to one delivery"
        );
    }

    // The whole fan-out is bounded by its wall budget: once the clock passes the deadline, the
    // subscribers not yet reached are Skipped (the client poll and the next event recover them),
    // and a Skipped push is NOT retried (only TimedOut is).
    #[tokio::test]
    async fn the_budget_skips_the_subscribers_past_the_wall() {
        // A clock that advances 10 units per read; width 1 so each subscriber is its own window.
        let clock = Cell::new(0u64);
        let now = || {
            let t = clock.get();
            clock.set(t + 10);
            t
        };
        let out = fan_out_with(10, 1, &now, 25, move |_i, _attempt| async move {
            PushOutcome::Delivered
        })
        .await;
        let delivered = out.iter().filter(|o| **o == PushOutcome::Delivered).count();
        let skipped = out.iter().filter(|o| **o == PushOutcome::Skipped).count();
        assert!(
            (1..10).contains(&delivered),
            "some delivered, the rest skipped"
        );
        assert_eq!(
            delivered + skipped,
            10,
            "every subscriber is delivered or skipped"
        );
        assert!(
            skipped > 0,
            "the budget stopped the fan-out short of the whole room"
        );
    }

    // The per-subscriber tally counts each outcome kind (the `/broadcast` answer's shape).
    #[test]
    fn the_tally_counts_each_outcome() {
        let t = FanOut::of(
            6,
            &[
                PushOutcome::Delivered,
                PushOutcome::Delivered,
                PushOutcome::NoSocket,
                PushOutcome::TimedOut,
                PushOutcome::Failed,
                PushOutcome::Skipped,
            ],
        );
        assert_eq!(t.subscribers, 6);
        assert_eq!(t.delivered, 2);
        assert_eq!(t.no_socket, 1);
        assert_eq!(t.timed_out, 1);
        assert_eq!(t.failed, 1);
        assert_eq!(t.skipped, 1);
    }

    // Source shape (RED on the pre-#668 sequential loop): the fan-out no longer awaits each hub push
    // inside a bare `for identity` loop; it drives through `fan_out_with` and bounds each push with
    // `with_do_op_timeout`. The old loop's `stub.fetch_with_request(preq).await.is_ok()` is gone.
    #[test]
    fn the_fan_out_is_bounded_concurrent_not_a_sequential_loop() {
        let src = include_str!("lib.rs");
        let start = src
            .find("pub(crate) async fn fan_out_broadcast(")
            .expect("the fan-out");
        let end = src[start..]
            .find("pub(crate) fn is_first_party_box(")
            .expect("the next item")
            + start;
        let body = &src[start..end];
        assert!(
            body.contains("fan_out_with("),
            "the fan-out drives the bounded-concurrent policy"
        );
        assert!(
            body.contains("with_do_op_timeout("),
            "each hub push is bounded by the forward op timeout"
        );
        assert!(
            body.contains("BROADCAST_FANOUT_WALL_BUDGET_MS"),
            "the whole fan-out is wall-bounded"
        );
        assert!(
            !body.contains("stub.fetch_with_request(preq).await.is_ok()"),
            "the pre-#668 sequential await-each-push loop is gone"
        );
    }
}

/// Message box #22 (a) and (c): the listing and the acknowledge answer a
/// transient storage error as the send does, and a listing whose box read
/// stalls on every attempt is a bounded 503. The host has no virtual clock
/// (`with_d1_op_timeout` awaits the op directly off wasm), so the bound is
/// pinned as the policy's arithmetic and the attempts' count, the mapping as
/// the answer to the error the stalled loop propagates.
#[cfg(test)]
mod list_store_error_tests {
    use super::*;
    use std::cell::Cell;

    /// The error `with_d1_op_timeout` answers when the bound wins.
    fn stalled() -> Error {
        Error::RustError("D1_ERROR: write op exceeded 2000ms bound (transient; retrying)".into())
    }

    fn real_fault() -> Error {
        Error::RustError("SQLITE_CONSTRAINT: no such column".into())
    }

    #[test]
    fn the_listing_answers_a_transient_error_503_err_d1_unavailable() {
        let (body, status) = list_store_error(stalled());
        assert_eq!(status, 503);
        assert_eq!(body["code"], "ERR_D1_UNAVAILABLE");
        assert_eq!(body["status"], "error");
        assert_eq!(
            routes::send_message::retry_after(&body, status),
            Some("1"),
            "with Retry-After"
        );
    }

    #[test]
    fn the_acknowledge_answers_a_transient_error_503_err_d1_unavailable() {
        let (body, status) = acknowledge_store_error(stalled());
        assert_eq!((status, &body["code"]), (503, &json!("ERR_D1_UNAVAILABLE")));
        assert_eq!(routes::send_message::retry_after(&body, status), Some("1"));
    }

    #[test]
    fn a_real_fault_keeps_its_500() {
        let (body, status) = list_store_error(real_fault());
        assert_eq!((status, &body["code"]), (500, &json!("ERR_INTERNAL_ERROR")));
        assert_eq!(routes::send_message::retry_after(&body, status), None);
        let (body, status) = acknowledge_store_error(real_fault());
        assert_eq!((status, &body["code"]), (500, &json!("ERR_INTERNAL_ERROR")));
    }

    /// Message box #43: D1's refusal of a statement past its bound-parameter
    /// limit is the request's shape, never the transient 503.
    #[test]
    fn too_many_sql_variables_is_never_err_d1_unavailable() {
        let past =
            Error::RustError("D1_ERROR: too many SQL variables at offset 412: SQLITE_ERROR".into());
        let (body, status) = acknowledge_store_error(past);
        assert_eq!((status, &body["code"]), (500, &json!("ERR_INTERNAL_ERROR")));
        assert_eq!(routes::send_message::retry_after(&body, status), None);
    }

    #[test]
    fn retry_after_rides_only_on_a_503_err_d1_unavailable() {
        use routes::send_message::retry_after;
        assert_eq!(
            retry_after(&json!({"code": "ERR_D1_UNAVAILABLE"}), 503),
            Some("1")
        );
        assert_eq!(
            retry_after(&json!({"code": "ERR_D1_UNAVAILABLE"}), 500),
            None
        );
        assert_eq!(
            retry_after(&json!({"code": "ERR_PAYMENT_PENDING"}), 503),
            None
        );
        assert_eq!(retry_after(&json!({"status": "success"}), 200), None);
    }

    /// (c): every attempt of the box read stalls. The loop stops after the
    /// bounded attempts, spends at most 6,150 ms doing it (under the 6,200 ms
    /// the issue names), and the listing answers 503, never 500.
    #[tokio::test]
    async fn a_listing_whose_box_read_stalls_on_every_attempt_answers_503_within_6200_ms() {
        let calls = Cell::new(0u32);
        let out: Result<Option<i64>> = storage::with_d1_bounded_read(|| {
            calls.set(calls.get() + 1);
            async { Err::<Option<i64>, _>(stalled()) }
        })
        .await;
        assert_eq!(calls.get(), 3, "D1_READ_ATTEMPTS, no unbounded loop");
        assert_eq!(storage::stalled_read_worst_ms(), 6_150);
        assert!(storage::stalled_read_worst_ms() < 6_200);
        let (body, status) = list_store_error(out.expect_err("the stall propagates"));
        assert_eq!((status, &body["code"]), (503, &json!("ERR_D1_UNAVAILABLE")));
    }
}
