//! The polling transport's half of the rule (0.8.14): a session acts as an
//! identity, and is served as one, only once a signed message of that
//! identity's key has verified on it, on polling as on the WebSocket.
//!
//! The Worker's polling handlers take an `Env` and a KV binding no host test can
//! mount, so this reads their source, as `attach_line_witness` does. The state
//! the rule rests on is driven in `engineio::session::verified_session_tests`.

fn src(path: &str) -> String {
    let root = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| ".".into());
    let p = format!("{root}/src/{path}");
    std::fs::read_to_string(&p).unwrap_or_else(|_| panic!("{p} is absent"))
}

/// The text of the fn starting at `head`, to the next line that closes it.
fn body<'a>(text: &'a str, head: &str, close: &str) -> &'a str {
    let a = text
        .find(head)
        .unwrap_or_else(|| panic!("`{head}` is absent"));
    let rest = &text[a..];
    &rest[..rest.find(close).unwrap_or(rest.len())]
}

/// What the polling handler does with an event not carried in a signed message:
/// everything after its `authMessage` branch.
fn plain_event_branch(worker: &str) -> &str {
    let ev = body(worker, "async fn handle_socketio_event(", "\n}\n");
    let carried = "handle_authmessage(env, kv, sid, nsp, &arg).await;";
    let at = ev.find(carried).expect("the signed carrier's branch") + carried.len();
    let rest = &ev[at..];
    let left = rest.find("return;").expect("the branch returns");
    &rest[left..]
}

/// `call` is made once in the polling Worker, in the arm of a signed message
/// that has verified, under the identity that message verified.
fn made_by_a_signed_event_alone(call: &str) {
    let worker = src("socketio_worker.rs");
    assert!(
        !plain_event_branch(&worker).contains(call),
        "`{call}` for a plain event"
    );
    let calls = worker.matches(call).count() - worker.matches(&format!("fn {call}")).count();
    assert_eq!(calls, 1, "`{call}` is made in one place");
    let auth = body(&worker, "async fn handle_authmessage(", "\n}\n");
    let arm = auth
        .find("AuthOutcome::AuthenticatedGeneral { payload } => {")
        .expect("the signed message's arm");
    let end = auth.find("AuthOutcome::Quiet => {}").expect("the arm ends");
    let at = auth.find(call).expect("the call");
    assert!(
        arm < at && at < end,
        "`{call}` is in the signed message's arm"
    );
}

#[test]
fn a_plain_event_is_refused_on_polling_as_on_websocket() {
    let worker = src("socketio_worker.rs");
    let polling = plain_event_branch(&worker);
    let session = src("engineio/session.rs");
    let ws = body(&session, "    async fn dispatch_socketio(", "\n    }\n");
    let ws = &ws[ws
        .find("// Any other non-`authMessage` Socket.IO EVENT")
        .expect("the WebSocket's refusal")..];
    let ws = &ws[..ws.find("SocketIoPacket::Ack").expect("its end")];
    for (transport, branch) in [("polling", polling), ("websocket", ws)] {
        assert!(
            branch.contains("dropping (use authMessage)"),
            "{transport}: dropped, with its log line"
        );
        for sent in [
            "append_to_queue(",
            "send_or_enqueue(",
            "emit_",
            "build_outbound_general(",
            "forward_",
            "mark_closed(",
            "save_",
            "touch_session(",
        ] {
            assert!(
                !branch.contains(sent),
                "{transport}: `{sent}` for a plain event"
            );
        }
    }
}

#[test]
fn on_polling_a_session_is_registered_for_live_messages_by_a_signed_event_alone() {
    made_by_a_signed_event_alone("register_sid_with_hub(");
    made_by_a_signed_event_alone("forward_event_to_message_hub(");
}

#[test]
fn on_polling_a_message_is_sent_by_a_signed_event_alone() {
    made_by_a_signed_event_alone("forward_event_to_message_hub(");
    let worker = src("socketio_worker.rs");
    assert_eq!(
        worker.matches("/internal/socketio-event\"").count(),
        1,
        "one way to the hub's events"
    );
}

/// The hub charges the budget and applies a permission in the send it is
/// forwarded, so the forward is where both begin.
#[test]
fn on_polling_a_budget_and_a_permission_are_used_by_a_signed_event_alone() {
    made_by_a_signed_event_alone("forward_event_to_message_hub(");
    let worker = src("socketio_worker.rs");
    for charge in ["send_budget", "permissions::", "process_send"] {
        assert!(!worker.contains(charge), "`{charge}` in the polling Worker");
    }
}

#[test]
fn on_polling_presence_is_told_by_a_signed_event_alone() {
    // A join is an event the hub is forwarded; the registration names the sid.
    made_by_a_signed_event_alone("forward_event_to_message_hub(");
    made_by_a_signed_event_alone("register_sid_with_hub(");
    let worker = src("socketio_worker.rs");
    assert!(!worker.contains("socketio-unregister"));
}

/// The two events of the session lane, served on the WebSocket alone: over
/// polling, after a handshake, each is answered `messageFailed` with the hub's
/// own words for an event it does not serve, and the answer is a reply on the
/// sender's own session, acting for no identity. (The body is held by value in
/// `socketio_worker::entry_line_witness`.)
#[test]
fn over_polling_a_session_attach_and_a_session_message_are_answered_as_before() {
    let worker = src("socketio_worker.rs");
    let polling = plain_event_branch(&worker);
    let answered = "answer_lane_event(env, kv, sid, &auth, &event_name).await";
    assert_eq!(polling.matches(answered).count(), 2);
    assert_eq!(
        worker.matches("answer_lane_event(").count(),
        3,
        "the two events alone, and the fn"
    );
    for event in ["ATTACH_EVENT", "INBOUND_EVENT"] {
        let arm = body(
            polling,
            &format!("if event_name == crate::session_lane::{event} {{"),
            "\n    }\n",
        );
        let gate = arm.find("auth.is_authenticated()").expect("a handshake");
        let answer = arm.find(answered).expect("the answer");
        assert!(gate < answer, "{event}: answered after a handshake alone");
    }

    let hub = src("message_hub.rs");
    let unserved = &hub[hub
        .find("MessageHub: socketio-event: unknown event")
        .expect("the hub's answer to an event it does not serve")..];
    let unserved = &unserved[..unserved.find(")]").expect("its end")];
    let value = body(&worker, "fn lane_event_answer(", "\n}\n");
    for text in [unserved, value] {
        assert!(text.contains("\"messageFailed\""));
        assert!(text.contains("format!(\"unknown event: {"));
    }

    let answer = body(&worker, "async fn answer_lane_event(", "\n}\n");
    assert!(answer.contains("append_to_queue(kv, sid, frame, sio_ttl(env)).await;"));
    for act in [
        "forward_",
        "register_",
        "hub_namespace",
        "durable_object",
        "identity_key",
        "save_",
        "touch_session(",
        "mark_",
        ".fetch",
    ] {
        assert!(!answer.contains(act), "the answer makes no `{act}`");
    }
}
