// OpenAPI 3.0 specification for the rust-message-box API.
// Served at GET /api-docs as a public endpoint (no auth required).
//
// The spec is assembled from helper functions to avoid exceeding the
// `json!` macro recursion limit that a single giant literal would hit.

use serde_json::{json, Value};

/// Returns the complete OpenAPI 3.0 spec as a `serde_json::Value`.
pub fn openapi_spec() -> Value {
    json!({
        "openapi": "3.0.3",
        "info": info(),
        "servers": [{ "url": "/", "description": "Current deployment" }],
        "components": components(),
        "paths": paths(),
        "tags": tags()
    })
}

fn info() -> Value {
    let budget = crate::payments::payment_budget_bytes();
    json!({
        "title": "rust-message-box",
        "description": format!("BSV message box service — authenticated message delivery with permissions, payments, and device registration. All authenticated endpoints use BRC-31 mutual authentication. It is a BSV message box server: each route below lists its answers and figures, and it exposes an opt-in R2 upload of a payment's BEEF (see `POST /beef/upload-url`). This host reads at most {budget} bytes of a payment, inline or uploaded (`[limits] payment_bytes`); `/sendMessage` answers a larger payment 413 `ERR_PAYMENT_SIZE`: a bound of this host, not a rule of the chain, and no verdict on the payment.\n\nRequest bodies, on every authenticated route (BRC-31 and the session lane): this host reads at most {body} bytes of one request's body (`SEND_BODY_BYTES`) and answers a larger one 413 `ERR_BODY_TOO_LARGE` (on `/sendMessage` the description names the send; on every other route, the request's body), before the body is read where its declared length is over the bound. That answer comes before the caller is authenticated, so it carries no BRC-104 signature; a client that requires signed answers reports it as an unsigned answer, with the status 413 and the code `ERR_BODY_TOO_LARGE` in the answer itself. This host reads at most {held} bytes of bodies at once at the BRC-31 layer ({lane} on the session lane, a count of its own) and answers a body that would pass that 503 `ERR_AUTH_BODIES_FULL` with `Retry-After` (send it again after the seconds named); and it waits at most {secs} seconds for a body to arrive, 408 `ERR_AUTH_BODY_TIMEOUT` past it. These are bounds of this host; each route below lists its 413, 408 and 503.\n\nThe routes outside this description read their bodies within figures of this host too. The bearer-gated producer routes check the bearer first (401 with nothing read) and then read at most {push} bytes of a `POST /push` body (a send's {body} bytes and {push_room} more for the `sender` it adds), {attest} of a `POST /session/attest` body and {bcast} of a `POST /broadcast` body (the largest event payload a subscriber accepts, {event} bytes, and {bcast_room} more for the broadcast's own fields), answering a larger one 413 `ERR_BODY_TOO_LARGE` in the shape above, the description naming the route and its figure (`The /broadcast body is {bcast_over} bytes and the relay reads at most {bcast} of it in one request.`); they read at most {bearer} bytes of bodies at once (503 `ERR_AUTH_BODIES_FULL` with `Retry-After` past it) and wait {secs} seconds (408 `ERR_AUTH_BODY_TIMEOUT`). The `/broadcast` figure counts the bytes of the request as the producer sends it, so a producer whose JSON encoder adds whitespace or escapes characters counts those bytes too. The Socket.IO polling POST (`POST /socket.io/?transport=polling&sid=…`) reads at most {poll} bytes of its batch, the `maxPayload` its Engine.IO handshake names, and at most {poll_held} bytes of polling bodies at once, a count of its own; it answers in plain text: 413 over the figure, 503 with `Retry-After` past its total, 408 past {secs} seconds.\n\nIn addition to the HTTP routes documented here, the service exposes a WebSocket endpoint at `GET /ws` (Upgrade: websocket) that serves the authenticated socket events (`joinRoom`, `leaveRoom`, `sendMessage`, etc.) on a per-identity hibernatable Cloudflare Durable Object. WebSocket APIs are out of OpenAPI 3.0 scope — OpenAPI does not model WS event channels — so they are intentionally not included in this spec. The project README's routes table lists `GET /ws`; AsyncAPI would be the appropriate spec format if a machine-readable description is needed in the future.", body = crate::validation::SEND_BODY_BYTES, held = crate::body_bounds::AUTH_HELD_BODY_BYTES, lane = crate::body_bounds::SESSION_LANE_HELD_BODY_BYTES, secs = bsv_middleware_cloudflare::DEFAULT_BODY_DEADLINE.as_secs(), push = crate::body_bounds::PUSH_BODY_BYTES, push_room = crate::body_bounds::PUSH_SENDER_ROOM_BYTES, attest = crate::body_bounds::ATTEST_BODY_BYTES, bcast = crate::body_bounds::BROADCAST_BODY_BYTES, bcast_over = crate::body_bounds::BROADCAST_BODY_BYTES + 1, event = crate::body_bounds::SUBSCRIBER_EVENT_PAYLOAD_BYTES, bcast_room = crate::body_bounds::BROADCAST_ENVELOPE_ROOM_BYTES, bearer = crate::body_bounds::BEARER_HELD_BODY_BYTES, poll = crate::body_bounds::POLLING_POST_BODY_BYTES, poll_held = crate::body_bounds::POLLING_POST_HELD_BODY_BYTES),
        "version": "0.1.0",
        "license": { "name": "Proprietary" }
    })
}

fn tags() -> Value {
    json!([
        { "name": "Health", "description": "Service health endpoints." },
        { "name": "Messages", "description": "Message sending, listing, and acknowledgment." },
        { "name": "Permissions", "description": "Delivery permission and fee management." },
        { "name": "Devices", "description": "FCM device registration for push notifications." },
        { "name": "WebRTC", "description": "The ICE credentials of a WebRTC hand, minted from the relay's TURN key. Off unless TURN_CREDENTIALS = \"on\"." }
    ])
}

// ---------------------------------------------------------------------------
// Components
// ---------------------------------------------------------------------------

fn components() -> Value {
    json!({
        "securitySchemes": {
            "BRC31Auth": {
                "type": "http",
                "scheme": "bearer",
                "description": "BRC-31 mutual authentication. The client must present a signed request envelope; the server validates the identity key and returns a signed response."
            }
        },
        "schemas": schemas()
    })
}

fn schemas() -> Value {
    let mut m = serde_json::Map::new();
    m.insert("ErrorResponse".into(), schema_error_response());
    m.insert("SendMessageRequest".into(), schema_send_message_request());
    m.insert("MessagePayload".into(), schema_message_payload());
    m.insert("PaymentPayload".into(), schema_payment_payload());
    m.insert("PaymentOutput".into(), schema_payment_output());
    m.insert("SendMessageResponse".into(), schema_send_message_response());
    m.insert("ListMessagesRequest".into(), schema_list_messages_request());
    m.insert(
        "ListMessagesResponse".into(),
        schema_list_messages_response(),
    );
    m.insert("MessageRow".into(), schema_message_row());
    m.insert("AcknowledgeRequest".into(), schema_acknowledge_request());
    m.insert("AcknowledgeResponse".into(), schema_acknowledge_response());
    m.insert(
        "SetPermissionRequest".into(),
        schema_set_permission_request(),
    );
    m.insert(
        "SetPermissionResponse".into(),
        schema_set_permission_response(),
    );
    m.insert("PermissionRow".into(), schema_permission_row());
    m.insert(
        "GetPermissionResponse".into(),
        schema_get_permission_response(),
    );
    m.insert(
        "ListPermissionsResponse".into(),
        schema_list_permissions_response(),
    );
    m.insert("QuoteSingleResponse".into(), schema_quote_single_response());
    m.insert("QuoteMultiResponse".into(), schema_quote_multi_response());
    m.insert(
        "RegisterDeviceRequest".into(),
        schema_register_device_request(),
    );
    m.insert(
        "RegisterDeviceResponse".into(),
        schema_register_device_response(),
    );
    m.insert("ListDevicesResponse".into(), schema_list_devices_response());
    m.insert("DeviceRow".into(), schema_device_row());
    m.insert("HealthResponse".into(), schema_health_response());
    Value::Object(m)
}

fn schema_error_response() -> Value {
    json!({
        "type": "object",
        "required": ["status", "code", "description"],
        "properties": {
            "status": { "type": "string", "enum": ["error"], "example": "error" },
            "code": { "type": "string", "description": "Machine-readable error code (e.g. ERR_MESSAGE_REQUIRED).", "example": "ERR_INVALID_REQUEST" },
            "description": { "type": "string", "description": "Human-readable error description.", "example": "An error occurred." }
        }
    })
}

fn schema_send_message_request() -> Value {
    json!({
        "type": "object",
        "required": ["message"],
        "properties": {
            "message": { "$ref": "#/components/schemas/MessagePayload" },
            "payment": { "$ref": "#/components/schemas/PaymentPayload" }
        }
    })
}

fn schema_message_payload() -> Value {
    json!({
        "type": "object",
        "required": ["messageBox", "body", "messageId"],
        "properties": {
            "recipient": {
                "description": "Single recipient public key or array of recipient public keys (compressed secp256k1, 66 hex chars). Mutually exclusive with `recipients`.",
                "oneOf": [
                    { "type": "string", "pattern": "^(02|03)[0-9a-fA-F]{64}$" },
                    { "type": "array", "items": { "type": "string", "pattern": "^(02|03)[0-9a-fA-F]{64}$" } }
                ]
            },
            "recipients": {
                "type": "array",
                "description": "Array of recipient public keys. Mutually exclusive with `recipient`.",
                "items": { "type": "string", "pattern": "^(02|03)[0-9a-fA-F]{64}$" }
            },
            "messageBox": { "type": "string", "description": "Name of the message box (e.g. \"inbox\", \"payment_inbox\", \"notifications\").", "example": "payment_inbox" },
            "messageId": {
                "description": "Unique message ID or array of IDs (one per recipient, same order).",
                "oneOf": [
                    { "type": "string" },
                    { "type": "array", "items": { "type": "string" } }
                ]
            },
            "body": {
                "description": "Message body — must be a non-empty string or JSON object.",
                "oneOf": [
                    { "type": "string", "minLength": 1 },
                    { "type": "object" }
                ]
            }
        }
    })
}

fn schema_payment_payload() -> Value {
    json!({
        "type": "object",
        "description": "Payment transaction data required when delivery or recipient fees apply.",
        "properties": {
            "tx": { "description": "Transaction data (BEEF hex string or object)." },
            "outputs": { "type": "array", "description": "Array of payment output descriptors.", "items": { "$ref": "#/components/schemas/PaymentOutput" } },
            "description": { "type": "string", "description": "Optional description of the payment." },
            "labels": { "type": "array", "items": { "type": "string" }, "description": "Optional labels for the payment." },
            "seekPermission": { "type": "boolean", "description": "Whether to request permission from the recipient." }
        }
    })
}

fn schema_payment_output() -> Value {
    json!({
        "type": "object",
        "required": ["outputIndex", "protocol"],
        "properties": {
            "outputIndex": { "type": "integer", "description": "Index of the transaction output." },
            "protocol": { "type": "string", "description": "Payment protocol identifier (e.g. \"wallet payment\")." },
            "paymentRemittance": { "description": "Optional payment remittance data." },
            "insertionRemittance": { "description": "Optional insertion remittance data." },
            "customInstructions": { "description": "Optional custom instructions." }
        }
    })
}

fn schema_send_message_response() -> Value {
    json!({
        "type": "object",
        "required": ["status", "message", "results"],
        "properties": {
            "status": { "type": "string", "enum": ["success"], "example": "success" },
            "message": { "type": "string", "description": "Human-readable summary.", "example": "Your message has been sent to 1 recipient(s)." },
            "results": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "recipient": { "type": "string", "description": "Recipient public key." },
                        "messageId": { "type": "string", "description": "The message ID assigned to this delivery." }
                    }
                }
            }
        }
    })
}

fn schema_list_messages_request() -> Value {
    json!({
        "type": "object",
        "required": ["messageBox"],
        "properties": {
            "messageBox": { "type": "string", "description": "Name of the message box to list.", "example": "payment_inbox" }
        }
    })
}

fn schema_list_messages_response() -> Value {
    json!({
        "type": "object",
        "required": ["status", "messages"],
        "properties": {
            "status": { "type": "string", "enum": ["success"] },
            "messages": { "type": "array", "items": { "$ref": "#/components/schemas/MessageRow" } }
        }
    })
}

fn schema_message_row() -> Value {
    json!({
        "type": "object",
        "properties": {
            "messageId": { "type": "string", "description": "Unique message identifier." },
            "body": { "type": "string", "description": "Raw message body (JSON string)." },
            "sender": { "type": "string", "description": "Sender public key." },
            "createdAt": { "type": "string", "description": "ISO 8601 creation timestamp." },
            "updatedAt": { "type": "string", "description": "ISO 8601 last-updated timestamp." }
        }
    })
}

fn schema_acknowledge_request() -> Value {
    json!({
        "type": "object",
        "required": ["messageIds"],
        "properties": {
            "messageIds": { "type": "array", "items": { "type": "string" }, "minItems": 1, "description": "Array of message IDs to acknowledge (delete)." }
        }
    })
}

fn schema_acknowledge_response() -> Value {
    json!({
        "type": "object",
        "required": ["status"],
        "properties": {
            "status": { "type": "string", "enum": ["success"] }
        }
    })
}

fn schema_set_permission_request() -> Value {
    json!({
        "type": "object",
        "required": ["messageBox", "recipientFee"],
        "properties": {
            "sender": { "type": "string", "description": "Sender public key (compressed secp256k1, 66 hex chars). Omit for box-wide default.", "pattern": "^(02|03)[0-9a-fA-F]{64}$" },
            "messageBox": { "type": "string", "description": "Message box name.", "example": "inbox" },
            "recipientFee": { "type": "integer", "description": "Fee in satoshis. -1 = blocked, 0 = always allow, >0 = payment required.", "example": 0 }
        }
    })
}

fn schema_set_permission_response() -> Value {
    json!({
        "type": "object",
        "required": ["status", "description"],
        "properties": {
            "status": { "type": "string", "enum": ["success"] },
            "description": { "type": "string", "description": "Human-readable description of the permission change.", "example": "Box-wide default for all senders to inbox is now always allowed." }
        }
    })
}

fn schema_permission_row() -> Value {
    json!({
        "type": "object",
        "properties": {
            "sender": { "type": "string", "nullable": true, "description": "Sender public key, or null for box-wide default." },
            "messageBox": { "type": "string", "description": "Message box name." },
            "recipientFee": { "type": "integer", "description": "Fee in satoshis (-1, 0, or positive)." },
            "status": { "type": "string", "enum": ["blocked", "always_allow", "payment_required"], "description": "Human-readable status derived from recipientFee." },
            "createdAt": { "type": "string", "description": "ISO 8601 creation timestamp." },
            "updatedAt": { "type": "string", "description": "ISO 8601 last-updated timestamp." }
        }
    })
}

fn schema_get_permission_response() -> Value {
    json!({
        "type": "object",
        "required": ["status", "description"],
        "properties": {
            "status": { "type": "string", "enum": ["success"] },
            "description": { "type": "string", "description": "Human-readable description." },
            "permission": {
                "nullable": true,
                "description": "The permission record, or null if none found.",
                "oneOf": [
                    { "$ref": "#/components/schemas/PermissionRow" },
                    { "type": "null" }
                ]
            }
        }
    })
}

fn schema_list_permissions_response() -> Value {
    json!({
        "type": "object",
        "required": ["status", "permissions", "totalCount"],
        "properties": {
            "status": { "type": "string", "enum": ["success"] },
            "permissions": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "sender": { "type": "string", "nullable": true },
                        "messageBox": { "type": "string" },
                        "recipientFee": { "type": "integer" },
                        "createdAt": { "type": "string" },
                        "updatedAt": { "type": "string" }
                    }
                }
            },
            "totalCount": { "type": "integer", "description": "Total number of permissions matching the filter." }
        }
    })
}

fn schema_quote_single_response() -> Value {
    json!({
        "type": "object",
        "required": ["status", "description", "quote"],
        "properties": {
            "status": { "type": "string", "enum": ["success"] },
            "description": { "type": "string", "example": "Message delivery quote generated." },
            "quote": {
                "type": "object",
                "properties": {
                    "deliveryFee": { "type": "integer", "description": "Server delivery fee in satoshis." },
                    "recipientFee": { "type": "integer", "description": "Recipient fee in satoshis (-1 = blocked, 0 = free, >0 = payment required)." }
                }
            }
        }
    })
}

fn schema_quote_multi_response() -> Value {
    json!({
        "type": "object",
        "required": ["status", "description", "quotesByRecipient", "totals", "blockedRecipients"],
        "properties": {
            "status": { "type": "string", "enum": ["success"] },
            "description": { "type": "string", "example": "Message delivery quotes generated for 3 recipients." },
            "quotesByRecipient": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "recipient": { "type": "string" },
                        "messageBox": { "type": "string" },
                        "deliveryFee": { "type": "integer" },
                        "recipientFee": { "type": "integer" },
                        "status": { "type": "string", "enum": ["blocked", "always_allow", "payment_required"] }
                    }
                }
            },
            "totals": {
                "type": "object",
                "properties": {
                    "deliveryFees": { "type": "integer" },
                    "recipientFees": { "type": "integer" },
                    "totalForPayableRecipients": { "type": "integer" }
                }
            },
            "blockedRecipients": { "type": "array", "items": { "type": "string" } }
        }
    })
}

fn schema_register_device_request() -> Value {
    json!({
        "type": "object",
        "required": ["fcmToken"],
        "properties": {
            "fcmToken": { "type": "string", "minLength": 1, "description": "Firebase Cloud Messaging device token." },
            "deviceId": { "type": "string", "description": "Optional client-assigned device identifier." },
            "platform": { "type": "string", "enum": ["ios", "android", "web"], "description": "Device platform." }
        }
    })
}

fn schema_register_device_response() -> Value {
    json!({
        "type": "object",
        "required": ["status", "message", "deviceId"],
        "properties": {
            "status": { "type": "string", "enum": ["success"] },
            "message": { "type": "string", "example": "Device registered successfully for push notifications" },
            "deviceId": { "type": "integer", "description": "Server-assigned device row ID." }
        }
    })
}

fn schema_list_devices_response() -> Value {
    json!({
        "type": "object",
        "required": ["status", "devices"],
        "properties": {
            "status": { "type": "string", "enum": ["success"] },
            "devices": { "type": "array", "items": { "$ref": "#/components/schemas/DeviceRow" } }
        }
    })
}

fn schema_device_row() -> Value {
    json!({
        "type": "object",
        "properties": {
            "id": { "type": "integer", "description": "Server-assigned device ID." },
            "deviceId": { "type": "string", "nullable": true, "description": "Client-assigned device identifier." },
            "platform": { "type": "string", "nullable": true, "description": "Device platform (ios, android, web)." },
            "fcmToken": { "type": "string", "description": "Truncated FCM token (last 10 characters prefixed with '...')." },
            "active": { "type": "boolean", "description": "Whether the device registration is active." },
            "createdAt": { "type": "string", "description": "ISO 8601 creation timestamp." },
            "updatedAt": { "type": "string", "description": "ISO 8601 last-updated timestamp." },
            "lastUsed": { "type": "string", "nullable": true, "description": "ISO 8601 timestamp of last push notification sent to this device." }
        }
    })
}

fn schema_health_response() -> Value {
    json!({
        "type": "object",
        "required": ["status", "message"],
        "properties": {
            "status": { "type": "string", "enum": ["success"] },
            "message": { "type": "string", "example": "rust-message-box is running" }
        }
    })
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

fn paths() -> Value {
    let mut m = serde_json::Map::new();
    m.insert("/health".into(), path_health());
    m.insert("/sendMessage".into(), path_send_message());
    m.insert("/listMessages".into(), path_list_messages());
    m.insert("/acknowledgeMessage".into(), path_acknowledge_message());
    m.insert("/permissions/set".into(), path_permissions_set());
    m.insert("/permissions/get".into(), path_permissions_get());
    m.insert("/permissions/list".into(), path_permissions_list());
    m.insert("/permissions/quote".into(), path_permissions_quote());
    m.insert("/registerDevice".into(), path_register_device());
    m.insert("/devices".into(), path_devices());
    m.insert("/beef/upload-url".into(), path_beef_upload_url());
    m.insert("/beef/download-url".into(), path_beef_download_url());
    m.insert("/listTranscript".into(), path_list_transcript());
    m.insert("/purgeTranscript".into(), path_purge_transcript());
    m.insert("/turn-credentials".into(), path_turn_credentials());
    m.insert(
        "/turn-credentials/revoke".into(),
        path_turn_credentials_revoke(),
    );
    for operations in m.values_mut() {
        for operation in operations
            .as_object_mut()
            .into_iter()
            .flat_map(|o| o.values_mut())
        {
            if let Some(responses) = operation
                .get_mut("responses")
                .and_then(Value::as_object_mut)
            {
                add_body_answers(responses);
            }
        }
    }
    Value::Object(m)
}

fn path_list_transcript() -> Value {
    json!({
        "post": {
            "summary": "[RUST-ONLY EXTENSION] Read the retained transcript of a message box",
            "description": "**Not available on TS or Go reference servers.** For message boxes in this deployment's RETAINED class (box types matching the `RETAIN_BOX_PREFIXES` config), `acknowledgeMessage` marks messages delivered instead of deleting them, and this endpoint returns the full ordered chain the caller was a party to: every retained message the caller RECEIVED plus every one it SENT — nothing more. Ordering is relay insertion order (stable); any application-level sequence numbers inside the bodies remain authoritative. `acknowledged` marks per-message delivery. Rule-13 honesty: an empty `messages` with `purgedAt` present means the caller's view was purged (`purgeReason`: `client` or `expired`); empty WITHOUT `purgedAt` means no messages ever existed — within the tombstone window (2× the retention TTL, after which tombstones are garbage-collected and a very old empty read is honestly ambiguous). Caveat: a purge by the counterparty of ITS OWN mailbox removes the caller's outbound copies without a tombstone visible here.",
            "operationId": "listTranscript",
            "tags": ["Messages"],
            "security": [{ "BRC31Auth": [] }],
            "requestBody": {
                "required": true,
                "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ListMessagesRequest" } } }
            },
            "responses": {
                "200": {
                    "description": "The caller-scoped retained transcript, oldest first.",
                    "content": { "application/json": { "schema": {
                        "type": "object",
                        "required": ["status", "messageBox", "retained", "messages"],
                        "properties": {
                            "status": { "type": "string", "enum": ["success"] },
                            "messageBox": { "type": "string" },
                            "retained": { "type": "boolean", "enum": [true] },
                            "messages": { "type": "array", "items": {
                                "type": "object",
                                "properties": {
                                    "messageId": { "type": "string" },
                                    "sender": { "type": "string" },
                                    "recipient": { "type": "string" },
                                    "body": { "type": "string" },
                                    "createdAt": { "type": "string" },
                                    "acknowledged": { "type": "boolean" }
                                }
                            }},
                            "purgedAt": { "type": "string", "description": "Present iff the caller's view was purged or expired." },
                            "purgeReason": { "type": "string", "enum": ["client", "expired"] }
                        }
                    }}}
                },
                "400": {
                    "description": "Validation error (missing or invalid messageBox).",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
                },
                "403": {
                    "description": "ERR_BOX_NOT_RETAINED — the box type is not in this deployment's retained class.",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
                },
                "500": {
                    "description": "Internal server error.",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
                }
            }
        }
    })
}

fn path_purge_transcript() -> Value {
    json!({
        "post": {
            "summary": "[RUST-ONLY EXTENSION] Purge the caller's retained rows of a message box",
            "description": "**Not available on TS or Go reference servers.** Deletes every retained message the caller RECEIVED in the given box type (its own mailbox rows — a sender can never retract messages it delivered to a counterparty) and records a tombstone so later transcript reads can distinguish 'purged' from 'never existed'. Only participants of the box (owner, sender, or recipient of at least one message) may purge; only boxes in the retained class (`RETAIN_BOX_PREFIXES`) are purgeable. Idempotent. A TTL backstop sweep (default 14 days, `RETAIN_TTL_DAYS`) expires abandoned retained boxes regardless.",
            "operationId": "purgeTranscript",
            "tags": ["Messages"],
            "security": [{ "BRC31Auth": [] }],
            "requestBody": {
                "required": true,
                "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ListMessagesRequest" } } }
            },
            "responses": {
                "200": {
                    "description": "Purge applied (deleted may be 0 on a repeat purge).",
                    "content": { "application/json": { "schema": {
                        "type": "object",
                        "required": ["status", "messageBox", "deleted"],
                        "properties": {
                            "status": { "type": "string", "enum": ["success"] },
                            "messageBox": { "type": "string" },
                            "deleted": { "type": "integer" }
                        }
                    }}}
                },
                "400": {
                    "description": "Validation error (missing or invalid messageBox).",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
                },
                "403": {
                    "description": "ERR_BOX_NOT_RETAINED or ERR_NOT_PARTICIPANT.",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
                },
                "500": {
                    "description": "Internal server error.",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
                }
            }
        }
    })
}

fn path_beef_download_url() -> Value {
    json!({
        "post": {
            "summary": "[RUST-ONLY EXTENSION] Presigned R2 URL to read a paid message's BEEF",
            "description": "**Not available on TS or Go reference servers.** A paid message's BEEF rests in R2 and the recipient's stored row carries its key (`payment.beefR2Key`), the verdict (`payment.verdict`) and the subject's txid (`payment.txid`), never the BEEF. `/listMessages` hands a payment of up to 2,000,000 bytes back inside `payment.tx`, in the shape the sender sent it, as before. A larger payment is listed without `payment.tx`; its recipient calls this route with the `messageId` and reads the BEEF from the presigned GET URL as a stream. Only the message's recipient is answered.",
            "operationId": "beefDownloadUrl",
            "tags": ["Messages"],
            "security": [{ "BRC31Auth": [] }],
            "requestBody": {
                "required": true,
                "content": { "application/json": { "schema": {
                    "type": "object",
                    "required": ["messageId"],
                    "properties": { "messageId": { "type": "string" } }
                }}}
            },
            "responses": {
                "200": {
                    "description": "Presigned URL valid for 10 minutes. Read with `GET`.",
                    "content": { "application/json": { "schema": {
                        "type": "object",
                        "required": ["status", "url", "key", "size", "expiresAt"],
                        "properties": {
                            "status": { "type": "string", "enum": ["success"] },
                            "url": { "type": "string", "description": "Presigned R2 GET URL (S3 v4 signed)." },
                            "key": { "type": "string", "description": "The R2 object key the row names." },
                            "size": { "type": "integer", "description": "The BEEF's size in bytes." },
                            "etag": { "type": "string", "description": "The etag of the object the door verified." },
                            "txid": { "type": "string", "description": "The subject's txid, when the door judged the payment." },
                            "verdict": { "type": "string", "enum": ["verified", "notJudged"] },
                            "expiresAt": { "type": "integer", "description": "Unix timestamp (seconds) at which the presigned URL expires." }
                        }
                    }}}
                },
                "400": {
                    "description": "ERR_MESSAGE_ID_REQUIRED.",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
                },
                "404": {
                    "description": "ERR_BEEF_KEY_NOT_FOUND: no message of the caller's with that id carries a payment at rest.",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
                },
                "500": {
                    "description": "ERR_SERVER_MISCONFIGURED: the R2 credentials are not set.",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
                }
            }
        }
    })
}

fn path_beef_upload_url() -> Value {
    json!({
        "post": {
            "summary": "[RUST-ONLY EXTENSION] Presigned R2 URL for a payment's BEEF",
            "description": format!("**Not available on TS or Go reference servers.** An opt-in extension: call `/beef/upload-url` to receive a presigned R2 PUT URL, upload the payment's BEEF bytes directly to R2, then POST `/sendMessage` with `payment.beefR2Key = <key>` instead of `payment.tx`. The inline `payment.tx` flow works across TS, Go, and Rust servers. An uploaded payment is held to the same bound as an inline one: this host reads at most {budget} bytes of a payment (`[limits] payment_bytes`), and `/sendMessage` answers a larger object 413 `ERR_PAYMENT_SIZE` from its stored length, before a byte of it is read; a bound of this host, not a rule of the chain, and no verdict on the payment. Within the bound the object is verified from R2 as a stream, and a verification one request does not finish is answered `503 ERR_PAYMENT_PENDING` (send the same `/sendMessage` again to continue).", budget = crate::payments::payment_budget_bytes()),
            "operationId": "beefUploadUrl",
            "tags": ["Messages"],
            "security": [{ "BRC31Auth": [] }],
            "responses": {
                "200": {
                    "description": "Presigned URL valid for 10 minutes. Upload with `PUT` and a `Content-Type` of `application/octet-stream`; the key must then be passed back in `sendMessage.payment.beefR2Key`.",
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "required": ["status", "url", "key", "expiresAt", "headers"],
                                "properties": {
                                    "status": { "type": "string", "enum": ["success"] },
                                    "url": { "type": "string", "description": "Presigned R2 PUT URL (S3 v4 signed)." },
                                    "key": { "type": "string", "description": "R2 object key scoped to the caller's identity key." },
                                    "expiresAt": { "type": "integer", "description": "Unix timestamp (seconds) at which the presigned URL expires." },
                                    "headers": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Since 0.4.4: headers the PUT must carry exactly as given (`x-amz-meta-recipient-identity-key`, the object's reader, the relay's identity key). They are signed into the URL; a PUT without them does not verify." }
                                }
                            }
                        }
                    }
                },
                "500": {
                    "description": "R2 not configured on this deployment (R2_ACCOUNT_ID / R2_ACCESS_KEY_ID / R2_SECRET_ACCESS_KEY / R2_BUCKET_NAME missing).",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
                }
            }
        }
    })
}

fn path_health() -> Value {
    json!({
        "get": {
            "summary": "Health check",
            "description": "Returns a simple status indicating the service is running. Requires BRC-31 authentication, matching the TS and Go reference servers which protect every route.",
            "operationId": "healthCheck",
            "tags": ["Health"],
            "security": [{ "BRC31Auth": [] }],
            "responses": {
                "200": {
                    "description": "Service is healthy.",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/HealthResponse" } } }
                },
                "401": {
                    "description": "Authentication required.",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
                }
            }
        }
    })
}

fn path_send_message() -> Value {
    json!({
        "post": {
            "summary": "Send message to one or more recipients",
            "description": "Delivers a message to one or more recipients' message boxes. Supports multi-recipient delivery with per-recipient message IDs. If any recipient has a fee configured, a payment transaction must be included. Blocked recipients cause the entire request to fail with ERR_DELIVERY_BLOCKED.",
            "operationId": "sendMessage",
            "tags": ["Messages"],
            "security": [{ "BRC31Auth": [] }],
            "requestBody": {
                "required": true,
                "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SendMessageRequest" } } }
            },
            "responses": send_message_responses()
        }
    })
}

/// The 413 of a route that takes a payment: the refusal of a payment over
/// this host's bound, its body the door's own (`payments::payment_size_refusal`).
fn payment_size_response() -> Value {
    let budget = crate::payments::payment_budget_bytes();
    let (payment_size, _) = crate::payments::payment_size_refusal(Some(budget + 1));
    json!({
        "description": format!("Not judged: the payment's bytes (its BEEF as bytes, inline in any shape of `payment.tx`, or uploaded and named by `payment.beefR2Key`) are over this host's bound of {budget} bytes (`[limits] payment_bytes`): ERR_PAYMENT_SIZE, with `budget` (the bound), `size` (the payment's bytes), `resource` `Size` and a one-sentence `description`. Measured from the encoding's length or the object's stored length, before any of the payment is parsed, verified or settled. A bound of this host, not a rule of the chain, and no verdict on the payment: pay with other coins. The figure is provisional: it is read again at each bsv-rs pin of this crate and raised to the door's natural figure when a pin allows it. A send whose first message id is already stored answers 400 ERR_DUPLICATE_MESSAGE instead. Also ERR_BODY_TOO_LARGE: the request body is over the relay's bound for one request ({body} bytes; answered before the body is read where its declared length is over the bound, before the caller is authenticated, so that answer carries no BRC-104 signature), or a payment a box keeps unjudged is over its row's bound.", body = crate::validation::SEND_BODY_BYTES),
        "content": { "application/json": {
            "schema": {
                "allOf": [
                    { "$ref": "#/components/schemas/ErrorResponse" },
                    { "type": "object", "properties": {
                        "resource": { "type": "string", "enum": ["Size"] },
                        "budget": { "type": "integer", "description": "This host's bound on a payment's bytes." },
                        "size": { "type": "integer", "description": "The payment's bytes." }
                    } }
                ]
            },
            "examples": {
                "paymentSize": { "value": payment_size },
                "bodyTooLarge": { "value": crate::validation::body_too_large(Some(crate::validation::SEND_BODY_BYTES as u64 + 1)).0 }
            }
        }}
    })
}

fn send_message_responses() -> Value {
    json!({
        "200": {
            "description": "Message(s) delivered successfully.",
            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SendMessageResponse" } } }
        },
        "400": {
            "description": "Validation error (missing fields, invalid recipient key, messageId count mismatch, duplicate message, missing payment); a payment the wallet does not accept (ERR_INSUFFICIENT_PAYMENT); or the door's own ask, ERR_SUBJECT_NOT_LAST (`subject`, `last`): this door judges the transaction written last: write the subject last. No honest writer is turned away: bsv-rs 0.8.15's `Beef::to_binary_atomic` (`src/transaction/beef.rs:981`) puts the subject last (`:1068-1073`), and `@bsv/sdk`'s `Beef.toBinaryAtomic` (bsv-blockchain/ts-stack 57c5f13, `packages/sdk/src/transaction/Beef.ts:1210`) writes the subject last (`:385-388`, `:1390`); the refusal goes when the door finds the subject by its txid, as the readers of both libraries do. A send one of whose message ids is stored is the duplicate (ERR_DUPLICATE_MESSAGE) before the wallet is asked, whatever payment it carries. A payment the wallet does not accept is one its own refusal says the payer's bytes cause: nothing was charged or stored; send again later, or with another payment.",
            "content": { "application/json": {
                "schema": { "$ref": "#/components/schemas/ErrorResponse" },
                "examples": {
                    "missingMessage": { "value": { "status": "error", "code": "ERR_MESSAGE_REQUIRED", "description": "Please provide a valid message to send!" } },
                    "invalidRecipient": { "value": { "status": "error", "code": "ERR_INVALID_RECIPIENT_KEY", "description": "Invalid recipient key: not-a-key" } },
                    "messageIdMismatch": { "value": { "status": "error", "code": "ERR_MESSAGEID_COUNT_MISMATCH", "description": "Provided 1 messageId for 2 recipients. Provide one messageId per recipient (same order)." } },
                    "duplicateMessage": { "value": { "status": "error", "code": "ERR_DUPLICATE_MESSAGE", "description": "Duplicate message." } },
                    "missingPayment": { "value": { "status": "error", "code": "ERR_MISSING_PAYMENT_TX", "description": "Payment transaction data is required for payable delivery." } },
                    "subjectNotLast": { "value": { "status": "error", "code": "ERR_SUBJECT_NOT_LAST", "description": "This door judges the transaction written last: write the subject last. The Atomic prefix names 6f1a…; the transaction written last is 09b4….", "subject": "6f1a…", "last": "09b4…" } },
                    "refusedByWallet": { "value": crate::handoff::wallet_did_not_take().0 }
                }
            }}
        },
        "409": {
            "description": "The delivery-fee payment was already used for another send: a delivery-fee payment serves one send, claimed for it in the batch that stores the send's rows (ERR_PAYMENT_USED, with `txid` and `outputIndex`, the outpoint the door judged). Nothing is handed to the wallet, announced or stored. Pay again for a new send. The same send again (the same sender, box, recipients, message ids and message) is answered as it was the first time.",
            "content": { "application/json": {
                "schema": {
                    "allOf": [
                        { "$ref": "#/components/schemas/ErrorResponse" },
                        { "type": "object", "properties": {
                            "txid": { "type": "string" },
                            "outputIndex": { "type": "integer" }
                        } }
                    ]
                },
                "examples": {
                    "paymentUsed": { "value": crate::handoff::payment_used(&"ab".repeat(32), 0).0 }
                }
            }}
        },
        "403": {
            "description": "One or more recipients have blocked the sender (ERR_DELIVERY_BLOCKED, `blockedRecipients`); or (0.8.1) the box is switched off by the operator's `BOXES_OFF` (ERR_BOX_OFF, the box named), refused before the send budget and before any store: nothing is stored and no budget is spent. Listings and acknowledgments of a switched-off box are served.",
            "content": { "application/json": {
                "schema": {
                    "allOf": [
                        { "$ref": "#/components/schemas/ErrorResponse" },
                        { "type": "object", "properties": { "blockedRecipients": { "type": "array", "items": { "type": "string" } } } }
                    ]
                },
                "examples": {
                    "blocked": { "value": { "status": "error", "code": "ERR_DELIVERY_BLOCKED", "description": "Blocked recipients: 02ab...", "blockedRecipients": ["02ab..."] } },
                    "boxOff": { "value": { "status": "error", "code": "ERR_BOX_OFF", "description": "box webrtc_signal is off" } }
                }
            }}
        },
        "413": payment_size_response(),
        "408": body_timeout_response(),
        "429": {
            "description": "The sender's send budget for the window is spent (ERR_SEND_BUDGET, with `windowStart`, `windowSecs`, `retryAt`); or (0.8.1, under `HUB_STORE = \"sql\"`) a recipient's mailbox holds 10,000 unacknowledged rows or 1 GiB of their text (ERR_INBOX_QUOTA_EXCEEDED, the reference's quota refusal, with `resource` (`messages` or `bytes`), `limit`, `held`, `recipient` and `freedBy`). Nothing is stored for that recipient; rows stored for the recipients before it stay, so a resend with the same message ids meets the duplicate answer for those. A send that owes a delivery fee is answered so before the wallet is asked, and nothing of it is charged or stored: its rows are D1 rows with their claim, not counted toward the mailbox's bound.",
            "content": { "application/json": {
                "schema": { "$ref": "#/components/schemas/ErrorResponse" },
                "examples": {
                    "inboxFull": { "value": {
                        "status": "error",
                        "code": "ERR_INBOX_QUOTA_EXCEEDED",
                        "description": "The recipient inbox storage quota has been reached. Retry after messages are acknowledged or expire.",
                        "resource": "messages",
                        "limit": 10000,
                        "held": 10000,
                        "recipient": "02ab...",
                        "freedBy": "acknowledgeMessage"
                    } }
                }
            }}
        },
        "500": {
            "description": "Internal server error; or (0.8.1) the operator's `HUB_STORE` is not `kv`, `sql` or `kv-drain` (ERR_HUB_STORE_INVALID, on every request until it is); or a send that owes a delivery fee whose batch the store did not take, not transient by the store's own classification (ERR_INTERNAL, `the send was not stored`, never the store's own words).",
            "content": { "application/json": {
                "schema": { "$ref": "#/components/schemas/ErrorResponse" },
                "examples": {
                    "sendNotStored": { "value": crate::routes::send_message::outcome_to_http(crate::routes::send_message::SendOutcome::InternalError { detail: "the send was not stored".into() }).0 }
                }
            }}
        },
        "503": send_unavailable_response()
    })
}

/// The 503 of `/sendMessage`: the bodies in hand (`bodies_full_response`);
/// and, for a send that owes a delivery fee, the payment's claim or the
/// send's message ids that could not be read, and a batch the store did not
/// take (0.8.12).
fn send_unavailable_response() -> Value {
    let mut response = bodies_full_response();
    response["description"] = json!(format!(
        "{} Or, for a send that owes a delivery fee: the payment's claim, or the send's message ids, could not be read (ERR_PAYMENT_UNAVAILABLE; the claim's table not migrated among the reasons): the send was not served, and nothing was charged or stored; or the send's batch was not stored and the store calls it transient (ERR_D1_UNAVAILABLE, with `Retry-After`): send the same request again (the answer says so when the host's wallet took its payment); or, under `HUB_STORE = \"sql\"` or `\"kv-drain\"`, a recipient's mailbox could not be asked before the wallet (ERR_D1_UNAVAILABLE, with `Retry-After`): nothing was charged or stored. None carries the store's own words.",
        bodies_full_text()
    ));
    let examples = &mut response["content"]["application/json"]["examples"];
    examples["claimUnread"] = json!({ "value": crate::handoff::claim_unread().0 });
    examples["sendNotStored"] = json!({ "value": crate::routes::send_message::outcome_to_http(
        crate::routes::send_message::SendOutcome::TransientError { detail: "the send was not stored".into() }
    ).0 });
    response
}

/// The 408 of every authenticated route: a body that did not arrive within
/// the deadline, the BRC-31 layer's and the session lane's answer.
fn body_timeout_response() -> Value {
    let secs = bsv_middleware_cloudflare::DEFAULT_BODY_DEADLINE.as_secs();
    let late = bsv_middleware_cloudflare::BodyRefusal::TimedOut {
        held: 0,
        waited_ms: secs * 1000,
        deadline_ms: secs * 1000,
    };
    json!({
        "description": format!("The request's body did not arrive within {secs} seconds, the longest this host waits for one (ERR_AUTH_BODY_TIMEOUT): a bound of this host. Nothing of the request is done."),
        "content": { "application/json": {
            "schema": body_refusal_schema(),
            "examples": { "bodyTimeout": { "value": late.to_json() } }
        }}
    })
}

/// The words of the 503 `ERR_AUTH_BODIES_FULL`.
fn bodies_full_text() -> String {
    format!("This host is reading as many request bodies as it reads at once ({held} bytes at the BRC-31 layer, {lane} on the session lane): ERR_AUTH_BODIES_FULL, with `Retry-After`; send the same request again after the seconds named. A bound of this host, not a fault of the request. Nothing of the request is done.", held = crate::body_bounds::AUTH_HELD_BODY_BYTES, lane = crate::body_bounds::SESSION_LANE_HELD_BODY_BYTES)
}

/// The 503 `ERR_AUTH_BODIES_FULL` example: the BRC-31 layer's answer.
fn bodies_full_example() -> Value {
    bsv_middleware_cloudflare::BodyRefusal::BodiesFull {
        held: 0,
        total: crate::body_bounds::AUTH_HELD_BODY_BYTES,
    }
    .to_json()
}

/// The schema of the layer's 408 and 503 bodies.
fn body_refusal_schema() -> Value {
    json!({ "type": "object", "properties": { "code": { "type": "string" }, "description": { "type": "string" } } })
}

/// The 413 of every authenticated route other than `/sendMessage`: a body
/// over `SEND_BODY_BYTES`, the request's answer (`validation::request_too_large`).
fn request_too_large_response() -> Value {
    let body = crate::validation::SEND_BODY_BYTES;
    json!({
        "description": format!("The request's body is over this host's bound of {body} bytes for one request: ERR_BODY_TOO_LARGE, `{{status, code, description}}`, the description naming the body's size where it is known. Answered before the body is read where its declared length is over the bound, and the read stops one byte past it. The answer comes before the caller is authenticated, so it carries no BRC-104 signature; a client that requires signed answers reports it as an unsigned answer, with the status 413 and the code ERR_BODY_TOO_LARGE in the answer itself. A bound of this host. Nothing of the request is done."),
        "content": { "application/json": {
            "schema": { "$ref": "#/components/schemas/ErrorResponse" },
            "examples": { "bodyTooLarge": { "value": crate::validation::request_too_large(Some(body as u64 + 1)).0 } }
        }}
    })
}

/// Every authenticated route's body answers: its 413 (where the route lists
/// none of its own), its 408, and its 503 (`ERR_AUTH_BODIES_FULL` added to a
/// 503 the route already lists).
fn add_body_answers(responses: &mut serde_json::Map<String, Value>) {
    responses
        .entry("413")
        .or_insert_with(request_too_large_response);
    responses.entry("408").or_insert_with(body_timeout_response);
    match responses.get_mut("503") {
        None => {
            responses.insert("503".into(), bodies_full_response());
        }
        Some(existing) => {
            let before = existing["description"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            existing["description"] = Value::String(format!("{before} Or: {}", bodies_full_text()));
            existing["headers"]["Retry-After"] = json!({ "schema": { "type": "integer" }, "description": "Seconds to wait before sending the request again." });
            let schema = existing["content"]["application/json"]["schema"].take();
            existing["content"]["application/json"]["schema"] =
                json!({ "oneOf": [schema, body_refusal_schema()] });
            existing["content"]["application/json"]["examples"]["bodiesFull"] =
                json!({ "value": bodies_full_example() });
        }
    }
}

/// The 503 of every authenticated route for a body this host cannot hold
/// now, the BRC-31 layer's and the session lane's answer.
fn bodies_full_response() -> Value {
    json!({
        "description": bodies_full_text(),
        "headers": { "Retry-After": { "schema": { "type": "integer" }, "description": "Seconds to wait before sending the request again." } },
        "content": { "application/json": {
            "schema": body_refusal_schema(),
            "examples": { "bodiesFull": { "value": bodies_full_example() } }
        }}
    })
}

fn path_list_messages() -> Value {
    json!({
        "post": {
            "summary": "List messages in a message box",
            "description": "Lists all messages in the authenticated user's specified message box. The identity key is derived from the BRC-31 auth context.",
            "operationId": "listMessages",
            "tags": ["Messages"],
            "security": [{ "BRC31Auth": [] }],
            "requestBody": {
                "required": true,
                "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ListMessagesRequest" } } }
            },
            "responses": list_messages_responses()
        }
    })
}

fn list_messages_responses() -> Value {
    json!({
        "200": {
            "description": "Messages listed successfully. Returns an empty array if the message box does not exist or has no messages.",
            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ListMessagesResponse" } } }
        },
        "400": {
            "description": "Validation error (missing or invalid messageBox).",
            "content": { "application/json": {
                "schema": { "$ref": "#/components/schemas/ErrorResponse" },
                "examples": {
                    "missingBox": { "value": { "status": "error", "code": "ERR_MESSAGEBOX_REQUIRED", "description": "Please provide the name of a valid MessageBox!" } },
                    "invalidBox": { "value": { "status": "error", "code": "ERR_INVALID_MESSAGEBOX", "description": "MessageBox name must be a string!" } }
                }
            }}
        },
        "500": {
            "description": "Internal server error.",
            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
        },
        "503": d1_unavailable("listing")
    })
}

/// The 503 the listing and the acknowledge answer when D1 stays unavailable
/// through the bounded retry (0.8.0, message box #22).
fn d1_unavailable(what: &str) -> Value {
    json!({
        "description": format!("The store (D1; under `HUB_STORE = \"sql\"` the caller's hub, and D1 for the rows the old path stored) did not answer the {what} within its bounded retry (at most 6,150 ms a D1 read); the same request may be sent again after the `Retry-After` seconds. ERR_D1_UNAVAILABLE."),
        "headers": { "Retry-After": { "schema": { "type": "integer" }, "description": "Seconds to wait before retrying." } },
        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
    })
}

fn path_acknowledge_message() -> Value {
    json!({
        "post": {
            "summary": "Acknowledge (delete) messages",
            "description": "Deletes one or more messages by their IDs from the authenticated user's mailbox. Only messages where the authenticated user is the recipient can be acknowledged.",
            "operationId": "acknowledgeMessage",
            "tags": ["Messages"],
            "security": [{ "BRC31Auth": [] }],
            "requestBody": {
                "required": true,
                "content": { "application/json": { "schema": { "$ref": "#/components/schemas/AcknowledgeRequest" } } }
            },
            "responses": acknowledge_responses()
        }
    })
}

fn acknowledge_responses() -> Value {
    json!({
        "200": {
            "description": "Message(s) acknowledged successfully.",
            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/AcknowledgeResponse" } } }
        },
        "400": {
            "description": "Validation error or message not found.",
            "content": { "application/json": {
                "schema": { "$ref": "#/components/schemas/ErrorResponse" },
                "examples": {
                    "missingIds": { "value": { "status": "error", "code": "ERR_MESSAGE_ID_REQUIRED", "description": "Please provide the IDs of messages to acknowledge." } },
                    "invalidFormat": { "value": { "status": "error", "code": "ERR_INVALID_MESSAGE_ID", "description": "Message IDs must be formatted as an array of strings!" } },
                    "notFound": { "value": { "status": "error", "code": "ERR_INVALID_ACKNOWLEDGMENT", "description": "Message not found!" } }
                }
            }}
        },
        "500": {
            "description": "Internal server error.",
            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
        },
        "503": d1_unavailable("acknowledgment")
    })
}

fn path_permissions_set() -> Value {
    json!({
        "post": {
            "summary": "Set message permission",
            "description": "Sets a delivery permission for the authenticated user's message box. Controls who can send messages and at what cost. If `sender` is omitted, sets the box-wide default for all senders. A recipientFee of -1 blocks delivery, 0 allows free delivery, and a positive value requires payment in satoshis.",
            "operationId": "setPermission",
            "tags": ["Permissions"],
            "security": [{ "BRC31Auth": [] }],
            "requestBody": {
                "required": true,
                "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SetPermissionRequest" } } }
            },
            "responses": permissions_set_responses()
        }
    })
}

fn permissions_set_responses() -> Value {
    json!({
        "200": {
            "description": "Permission set successfully.",
            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SetPermissionResponse" } } }
        },
        "400": {
            "description": "Validation error (missing fields, invalid public key, invalid fee).",
            "content": { "application/json": {
                "schema": { "$ref": "#/components/schemas/ErrorResponse" },
                "examples": {
                    "missingFields": { "value": { "status": "error", "code": "ERR_INVALID_REQUEST", "description": "messageBox (string) and recipientFee (number) are required. sender (string) is optional for box-wide settings." } },
                    "invalidKey": { "value": { "status": "error", "code": "ERR_INVALID_PUBLIC_KEY", "description": "Invalid sender public key format." } },
                    "invalidFee": { "value": { "status": "error", "code": "ERR_INVALID_FEE_VALUE", "description": "recipientFee must be an integer (-1, 0, or positive number)." } }
                }
            }}
        },
        "500": {
            "description": "Database error.",
            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
        }
    })
}

fn path_permissions_get() -> Value {
    json!({
        "get": {
            "summary": "Get permission for sender/box",
            "description": "Retrieves the delivery permission for a specific sender (or box-wide default if sender is omitted) to the authenticated user's message box. Returns null for the permission field if no permission record exists.",
            "operationId": "getPermission",
            "tags": ["Permissions"],
            "security": [{ "BRC31Auth": [] }],
            "parameters": [
                { "name": "messageBox", "in": "query", "required": true, "description": "Message box name.", "schema": { "type": "string" } },
                { "name": "sender", "in": "query", "required": false, "description": "Sender public key (compressed secp256k1). Omit to query the box-wide default.", "schema": { "type": "string" } }
            ],
            "responses": permissions_get_responses()
        }
    })
}

fn permissions_get_responses() -> Value {
    json!({
        "200": {
            "description": "Permission retrieved (may be null if none set).",
            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/GetPermissionResponse" } } }
        },
        "400": {
            "description": "Missing or invalid parameters.",
            "content": { "application/json": {
                "schema": { "$ref": "#/components/schemas/ErrorResponse" },
                "examples": {
                    "missingBox": { "value": { "status": "error", "code": "ERR_MISSING_PARAMETERS", "description": "messageBox parameter is required." } },
                    "invalidKey": { "value": { "status": "error", "code": "ERR_INVALID_PUBLIC_KEY", "description": "Invalid sender public key format." } }
                }
            }}
        },
        "500": {
            "description": "Internal server error.",
            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
        }
    })
}

fn path_permissions_list() -> Value {
    json!({
        "get": {
            "summary": "List permissions with pagination",
            "description": "Lists all delivery permissions for the authenticated user with optional filtering by message box. Supports pagination via limit/offset and sort order on created_at.",
            "operationId": "listPermissions",
            "tags": ["Permissions"],
            "security": [{ "BRC31Auth": [] }],
            "parameters": permissions_list_params(),
            "responses": permissions_list_responses()
        }
    })
}

fn permissions_list_params() -> Value {
    json!([
        { "name": "messageBox", "in": "query", "required": false, "description": "Optional filter by message box name.", "schema": { "type": "string" } },
        { "name": "limit", "in": "query", "required": false, "description": "Maximum number of results to return (1-1000, default 100).", "schema": { "type": "integer", "minimum": 1, "maximum": 1000, "default": 100 } },
        { "name": "offset", "in": "query", "required": false, "description": "Number of results to skip (default 0).", "schema": { "type": "integer", "minimum": 0, "default": 0 } },
        { "name": "createdAtOrder", "in": "query", "required": false, "description": "Sort order for created_at (default \"desc\").", "schema": { "type": "string", "enum": ["asc", "desc"], "default": "desc" } }
    ])
}

fn permissions_list_responses() -> Value {
    json!({
        "200": {
            "description": "Permissions listed successfully.",
            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ListPermissionsResponse" } } }
        },
        "400": {
            "description": "Invalid pagination parameters.",
            "content": { "application/json": {
                "schema": { "$ref": "#/components/schemas/ErrorResponse" },
                "examples": {
                    "invalidLimit": { "value": { "status": "error", "code": "ERR_INVALID_LIMIT", "description": "Limit must be a number between 1 and 1000" } },
                    "invalidOffset": { "value": { "status": "error", "code": "ERR_INVALID_OFFSET", "description": "Offset must be a non-negative number" } }
                }
            }}
        },
        "500": {
            "description": "Internal server error.",
            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
        }
    })
}

fn path_permissions_quote() -> Value {
    json!({
        "get": {
            "summary": "Get delivery pricing",
            "description": "Generates a delivery fee quote for sending to one or more recipients in a given message box. For a single recipient, returns a simple quote object. For multiple recipients, returns per-recipient breakdowns with totals and blocked-recipient information. The authenticated user is the sender.",
            "operationId": "quotePermission",
            "tags": ["Permissions"],
            "security": [{ "BRC31Auth": [] }],
            "parameters": [
                { "name": "messageBox", "in": "query", "required": true, "description": "Message box name.", "schema": { "type": "string" } },
                { "name": "recipient", "in": "query", "required": true, "description": "Recipient public key(s). Repeat for multiple recipients (e.g. ?recipient=02abc...&recipient=03def...).", "schema": { "type": "string" } }
            ],
            "responses": permissions_quote_responses()
        }
    })
}

fn permissions_quote_responses() -> Value {
    json!({
        "200": {
            "description": "Quote generated. Response shape depends on number of recipients.",
            "content": { "application/json": {
                "schema": {
                    "oneOf": [
                        { "$ref": "#/components/schemas/QuoteSingleResponse" },
                        { "$ref": "#/components/schemas/QuoteMultiResponse" }
                    ]
                }
            }}
        },
        "400": {
            "description": "Missing or invalid parameters.",
            "content": { "application/json": {
                "schema": { "$ref": "#/components/schemas/ErrorResponse" },
                "examples": {
                    "missingParams": { "value": { "status": "error", "code": "ERR_MISSING_PARAMETERS", "description": "recipient and messageBox parameters are required." } },
                    "invalidKey": { "value": { "status": "error", "code": "ERR_INVALID_PUBLIC_KEY", "description": "Invalid recipient public key at index(es): 0." } }
                }
            }}
        },
        "500": {
            "description": "Internal server error.",
            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
        }
    })
}

fn path_register_device() -> Value {
    json!({
        "post": {
            "summary": "Register FCM device",
            "description": "Registers or updates a device for Firebase Cloud Messaging push notifications. Uses UPSERT semantics — if the FCM token already exists for this user, the record is replaced.",
            "operationId": "registerDevice",
            "tags": ["Devices"],
            "security": [{ "BRC31Auth": [] }],
            "requestBody": {
                "required": true,
                "content": { "application/json": { "schema": { "$ref": "#/components/schemas/RegisterDeviceRequest" } } }
            },
            "responses": register_device_responses()
        }
    })
}

fn register_device_responses() -> Value {
    json!({
        "200": {
            "description": "Device registered successfully.",
            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/RegisterDeviceResponse" } } }
        },
        "400": {
            "description": "Validation error (invalid FCM token or platform).",
            "content": { "application/json": {
                "schema": { "$ref": "#/components/schemas/ErrorResponse" },
                "examples": {
                    "invalidToken": { "value": { "status": "error", "code": "ERR_INVALID_FCM_TOKEN", "description": "fcmToken must be a non-empty string." } },
                    "invalidPlatform": { "value": { "status": "error", "code": "ERR_INVALID_PLATFORM", "description": "platform must be one of: ios, android, web" } }
                }
            }}
        },
        "500": {
            "description": "Database error.",
            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
        }
    })
}

fn path_devices() -> Value {
    json!({
        "get": {
            "summary": "List registered devices",
            "description": "Lists all FCM device registrations for the authenticated user. FCM tokens are truncated in the response (last 10 characters with '...' prefix).",
            "operationId": "listDevices",
            "tags": ["Devices"],
            "security": [{ "BRC31Auth": [] }],
            "responses": {
                "200": {
                    "description": "Devices listed successfully.",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ListDevicesResponse" } } }
                },
                "500": {
                    "description": "Database error.",
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
                }
            }
        }
    })
}

fn error_ref(description: &str) -> Value {
    json!({
        "description": description,
        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
    })
}

fn path_turn_credentials() -> Value {
    json!({
        "post": {
            "summary": "Mint the ICE servers of a WebRTC hand",
            "description": "Answers the ICE servers, TURN credentials included, for the authenticated identity, from the relay's Cloudflare Realtime TURN key (never sent to a client). The ttl is TURN_TTL_SECONDS, at most 172800 s; `expiresAt` is milliseconds since the epoch, the moment the request to Cloudflare started plus the ttl. Before Cloudflare is asked the mint is charged, all or none, to four hourly budgets in this order: the identity, the source group (an IPv4 address or an IPv6 /64, from CF-Connecting-IP), the IPv6 /48 above it and the Worker. A Cloudflare failure keeps the charge.",
            "operationId": "turnCredentials",
            "tags": ["WebRTC"],
            "security": [{ "BRC31Auth": [] }],
            "requestBody": {
                "required": false,
                "content": { "application/json": { "schema": {
                    "type": "object",
                    "properties": { "identityKey": { "type": "string", "description": "Optional; when present it must be the caller's own identity key." } }
                } } }
            },
            "responses": {
                "200": {
                    "description": "The ICE servers and their expiry.",
                    "content": { "application/json": { "schema": {
                        "type": "object",
                        "required": ["status", "iceServers", "expiresAt"],
                        "properties": {
                            "status": { "type": "string", "enum": ["success"] },
                            "iceServers": { "type": "array", "items": {
                                "type": "object",
                                "required": ["urls"],
                                "properties": {
                                    "urls": { "type": "array", "items": { "type": "string" } },
                                    "username": { "type": "string" },
                                    "credential": { "type": "string" }
                                }
                            } },
                            "expiresAt": { "type": "integer", "description": "Milliseconds since the epoch." }
                        }
                    } } }
                },
                "400": error_ref("The body is neither empty nor a JSON object (ERR_INVALID_JSON)."),
                "403": error_ref("The route is off (ERR_TURN_OFF), or the body names another identity (ERR_TURN_NOT_CALLER); nothing is charged."),
                "429": error_ref("A budget is spent (ERR_TURN_BUDGET); `budget` names it (identity, source, prefix48 or total), `retryAt` is when the next window opens (unix seconds)."),
                "502": error_ref("Cloudflare did not mint credentials (ERR_TURN_PROVIDER); the request was charged."),
                "503": error_ref("The TURN key is not configured (ERR_SERVER_MISCONFIGURED, nothing charged), or the budget could not be read (ERR_TURN_UNAVAILABLE).")
            }
        }
    })
}

fn path_turn_credentials_revoke() -> Value {
    json!({
        "post": {
            "summary": "Revoke a TURN username the caller minted",
            "description": "The hand's close: Cloudflare revokes the username's credentials. Only the identity that minted a username may revoke it; any other username is 404, so a username is not disclosed as existing.",
            "operationId": "turnCredentialsRevoke",
            "tags": ["WebRTC"],
            "security": [{ "BRC31Auth": [] }],
            "requestBody": {
                "required": true,
                "content": { "application/json": { "schema": {
                    "type": "object",
                    "required": ["username"],
                    "properties": { "username": { "type": "string" } }
                } } }
            },
            "responses": {
                "200": {
                    "description": "Revoked.",
                    "content": { "application/json": { "schema": {
                        "type": "object",
                        "properties": {
                            "status": { "type": "string", "enum": ["success"] },
                            "revoked": { "type": "boolean", "enum": [true] }
                        }
                    } } }
                },
                "400": error_ref("No username (ERR_USERNAME_REQUIRED)."),
                "403": error_ref("The route is off (ERR_TURN_OFF)."),
                "404": error_ref("No credential of this identity has that username (ERR_TURN_CREDENTIAL_NOT_FOUND)."),
                "502": error_ref("Cloudflare did not revoke (ERR_TURN_PROVIDER); ask again."),
                "503": error_ref("The TURN key is not configured, or the record could not be read.")
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_is_valid_json() {
        let spec = openapi_spec();
        assert_eq!(spec["openapi"], "3.0.3");
        assert_eq!(spec["info"]["title"], "rust-message-box");
    }

    #[test]
    fn spec_has_all_paths() {
        let spec = openapi_spec();
        let paths = spec["paths"].as_object().unwrap();
        let expected = vec![
            "/health",
            "/sendMessage",
            "/listMessages",
            "/acknowledgeMessage",
            "/permissions/set",
            "/permissions/get",
            "/permissions/list",
            "/permissions/quote",
            "/registerDevice",
            "/devices",
            "/beef/upload-url",
            "/beef/download-url",
            "/listTranscript",
            "/purgeTranscript",
            "/turn-credentials",
            "/turn-credentials/revoke",
        ];
        for path in &expected {
            assert!(paths.contains_key(*path), "Missing path: {}", path);
        }
        assert_eq!(paths.len(), expected.len());
    }

    #[test]
    fn spec_send_message_names_the_box_switch_and_the_full_mailbox() {
        let spec = openapi_spec();
        let r = &spec["paths"]["/sendMessage"]["post"]["responses"];
        assert_eq!(
            r["403"]["content"]["application/json"]["examples"]["boxOff"]["value"]["code"],
            "ERR_BOX_OFF"
        );
        let full = &r["429"]["content"]["application/json"]["examples"]["inboxFull"]["value"];
        let (body, _) = crate::mailbox::full_answer(
            &crate::mailbox::Full {
                resource: "messages".into(),
                limit: 10_000,
                held: 10_000,
            },
            "02ab...",
        );
        assert_eq!(
            *full, body,
            "the documented 429 is the one the mailbox answers"
        );
        assert!(r["429"]["description"]
            .as_str()
            .unwrap()
            .contains("ERR_SEND_BUDGET"));
    }

    #[test]
    fn spec_send_message_names_the_payment_size_refusal() {
        let spec = openapi_spec();
        let budget = crate::payments::payment_budget_bytes();
        let r = &spec["paths"]["/sendMessage"]["post"]["responses"]["413"];
        let example = &r["content"]["application/json"]["examples"]["paymentSize"]["value"];
        assert_eq!(
            *example,
            crate::payments::payment_size_refusal(Some(budget + 1)).0,
            "the documented 413 is the one the door answers"
        );
        assert_eq!(example["code"], "ERR_PAYMENT_SIZE");
        assert_eq!(example["budget"], budget);
        let said = r["description"].as_str().unwrap();
        assert!(said.contains(&format!("{budget} bytes")), "{said}");
        assert!(said.contains("The figure is provisional: it is read again at each bsv-rs pin of this crate and raised to the door's natural figure when a pin allows it."));
        for text in [
            spec["info"]["description"].as_str().unwrap(),
            spec["paths"]["/beef/upload-url"]["post"]["description"]
                .as_str()
                .unwrap(),
        ] {
            assert!(
                text.contains(&format!("at most {budget} bytes of a payment")),
                "{text}"
            );
            assert!(text.contains("ERR_PAYMENT_SIZE"), "{text}");
            assert!(!text.contains("refused for its size"), "{text}");
        }
    }

    /// The documented body answers are the ones the doors answer: the
    /// relay's 413 for a send over `SEND_BODY_BYTES`, the 408 and the 503.
    #[test]
    fn spec_send_message_names_the_body_bounds() {
        let spec = openapi_spec();
        let responses = &spec["paths"]["/sendMessage"]["post"]["responses"];
        let over =
            &responses["413"]["content"]["application/json"]["examples"]["bodyTooLarge"]["value"];
        let size = crate::validation::SEND_BODY_BYTES as u64 + 1;
        let refusal = bsv_middleware_cloudflare::BodyRefusal::TooLarge {
            size: Some(size),
            budget: crate::body_bounds::AUTH_BODY_BYTES,
        };
        assert_eq!(
            Some((over.clone(), 413)),
            crate::body_bounds::layer_refusal_answer("/sendMessage", 413, &refusal.to_json()),
            "the documented 413 is the one a sender gets"
        );
        assert_eq!(over["code"], "ERR_BODY_TOO_LARGE");
        assert_eq!(
            responses["408"]["content"]["application/json"]["examples"]["bodyTimeout"]["value"]
                ["code"],
            "ERR_AUTH_BODY_TIMEOUT"
        );
        let full = &responses["503"];
        assert_eq!(
            full["content"]["application/json"]["examples"]["bodiesFull"]["value"]["code"],
            "ERR_AUTH_BODIES_FULL"
        );
        assert!(full["headers"].get("Retry-After").is_some());
        let info = spec["info"]["description"].as_str().unwrap();
        assert!(
            info.contains("at most 12582912 bytes of one request's body"),
            "{info}"
        );
        assert!(info.contains("at most 25165824 bytes of bodies"), "{info}");
        assert!(info.contains("carries no BRC-104 signature"), "{info}");
        assert!(info.contains("at most 30 seconds"), "{info}");
        for figure in [
            "at most 12583040 bytes of a `POST /push` body",
            "16384 of a `POST /session/attest` body",
            "1049600 of a `POST /broadcast` body",
            "the largest event payload a subscriber accepts, 1048576",
            "read at most 12583040 bytes of bodies at once",
            "reads at most 1000000 bytes of its batch",
            "at most 4194304 bytes of polling bodies at once",
            "It is a BSV message box server: each route below lists its answers and figures",
            "an opt-in R2 upload of a payment's BEEF (see `POST /beef/upload-url`)",
            "serves the authenticated socket events (`joinRoom`, `leaveRoom`, `sendMessage`, etc.)",
            "The `/broadcast` figure counts the bytes of the request as the producer sends it, so a producer whose JSON encoder adds whitespace or escapes characters counts those bytes too.",
        ] {
            assert!(info.contains(figure), "{figure}: {info}");
        }
    }

    /// Every route lists the 408 and the 503 of a body, and a 413; on a
    /// route that is not a send the 413's example is the request's answer.
    #[test]
    fn spec_every_route_lists_its_body_answers() {
        let spec = openapi_spec();
        for (path, operations) in spec["paths"].as_object().unwrap() {
            for (method, operation) in operations.as_object().unwrap() {
                let r = &operation["responses"];
                for status in ["408", "413", "503"] {
                    assert!(r.get(status).is_some(), "{method} {path}: {status}");
                }
                assert_eq!(
                    r["408"]["content"]["application/json"]["examples"]["bodyTimeout"]["value"]
                        ["code"],
                    "ERR_AUTH_BODY_TIMEOUT",
                    "{method} {path}"
                );
                assert_eq!(
                    r["503"]["content"]["application/json"]["examples"]["bodiesFull"]["value"]
                        ["code"],
                    "ERR_AUTH_BODIES_FULL",
                    "{method} {path}"
                );
                assert!(
                    r["503"]["headers"].get("Retry-After").is_some(),
                    "{method} {path}"
                );
            }
        }
        let list = &spec["paths"]["/listMessages"]["post"]["responses"];
        let over = &list["413"]["content"]["application/json"]["examples"]["bodyTooLarge"]["value"];
        let refusal = bsv_middleware_cloudflare::BodyRefusal::TooLarge {
            size: Some(crate::validation::SEND_BODY_BYTES as u64 + 1),
            budget: crate::body_bounds::AUTH_BODY_BYTES,
        };
        assert_eq!(
            Some((over.clone(), 413)),
            crate::body_bounds::layer_refusal_answer("/listMessages", 413, &refusal.to_json()),
        );
        assert!(!over["description"].as_str().unwrap().contains("send"));
        assert!(list["503"]["description"]
            .as_str()
            .unwrap()
            .contains("ERR_D1_UNAVAILABLE"));
    }

    #[test]
    fn spec_health_is_authenticated() {
        let spec = openapi_spec();
        let health = &spec["paths"]["/health"]["get"];
        // /health is behind BRC-31 auth, matching TS and Go reference servers.
        assert!(health.get("security").is_some());
    }

    #[test]
    fn spec_authenticated_endpoints_have_security() {
        let spec = openapi_spec();
        let auth_paths = vec![
            ("/sendMessage", "post"),
            ("/listMessages", "post"),
            ("/acknowledgeMessage", "post"),
            ("/permissions/set", "post"),
            ("/permissions/get", "get"),
            ("/permissions/list", "get"),
            ("/permissions/quote", "get"),
            ("/registerDevice", "post"),
            ("/devices", "get"),
            ("/beef/upload-url", "post"),
            ("/beef/download-url", "post"),
            ("/listTranscript", "post"),
            ("/purgeTranscript", "post"),
            ("/turn-credentials", "post"),
            ("/turn-credentials/revoke", "post"),
        ];
        for (path, method) in auth_paths {
            let endpoint = &spec["paths"][path][method];
            assert!(
                endpoint.get("security").is_some(),
                "Missing security on {} {}",
                method.to_uppercase(),
                path
            );
        }
    }

    #[test]
    fn spec_components_has_security_scheme() {
        let spec = openapi_spec();
        assert!(spec["components"]["securitySchemes"]["BRC31Auth"].is_object());
    }

    #[test]
    fn spec_all_endpoints_have_responses() {
        let spec = openapi_spec();
        let paths = spec["paths"].as_object().unwrap();
        for (path, methods) in paths {
            let methods_obj = methods.as_object().unwrap();
            for (method, endpoint) in methods_obj {
                assert!(
                    endpoint.get("responses").is_some(),
                    "Missing responses on {} {}",
                    method.to_uppercase(),
                    path
                );
            }
        }
    }

    #[test]
    fn spec_post_endpoints_have_request_body() {
        let spec = openapi_spec();
        let post_paths = vec![
            "/sendMessage",
            "/listMessages",
            "/acknowledgeMessage",
            "/permissions/set",
            "/registerDevice",
        ];
        for path in post_paths {
            let endpoint = &spec["paths"][path]["post"];
            assert!(
                endpoint.get("requestBody").is_some(),
                "Missing requestBody on POST {}",
                path
            );
        }
    }

    #[test]
    fn spec_get_endpoints_with_params_have_parameters() {
        let spec = openapi_spec();
        let get_param_paths = vec![
            "/permissions/get",
            "/permissions/list",
            "/permissions/quote",
        ];
        for path in get_param_paths {
            let endpoint = &spec["paths"][path]["get"];
            assert!(
                endpoint.get("parameters").is_some(),
                "Missing parameters on GET {}",
                path
            );
        }
    }
}
