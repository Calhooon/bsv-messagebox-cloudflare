-- 0012: a delivery-fee payment is claimed for one send (0.8.12).
--
-- ADDITIVE ONLY (D1 discipline: never DROP/RENAME). Applied explicitly with
-- `wrangler d1 migrations apply <db> -c <config> --remote` BEFORE deploying the
-- worker build that claims a payment: every send that pays a delivery fee
-- reads its claim here first and writes it here, so a Worker serving without
-- this table cannot read the claim of any such send and refuses it (503
-- ERR_PAYMENT_UNAVAILABLE, before anything is handed to the wallet; nothing is
-- charged or stored). The table is additive: a rollback runs on the migrated
-- schema unchanged.
-- One row per delivery-fee payment the relay has served a send on: the
-- outpoint the payment door judged (the subject's txid and the index of the
-- delivery output) and the digest of the send it was claimed for (the
-- authenticated sender, the box, each recipient with its message id, and the
-- hash of the message in its canonical form: `handoff::send_digest`). The
-- claim is written in the same batch as the send's rows and the fee the send
-- owes, so they land together or not at all. The same send again (the same
-- digest) is answered as it was the first time; the outpoint under another
-- digest is refused by name (409 ERR_PAYMENT_USED). Rows are never deleted: a
-- payment is a receipt for one request.
CREATE TABLE IF NOT EXISTS fee_claims (
    txid TEXT NOT NULL,                     -- the subject the door judged, display hex
    output_index INTEGER NOT NULL,          -- the delivery output the door judged
    send_digest TEXT NOT NULL,              -- SHA-256 hex of the send (`handoff::send_digest`)
    sender TEXT NOT NULL,                   -- the authenticated sender's identity key
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (txid, output_index)
);
