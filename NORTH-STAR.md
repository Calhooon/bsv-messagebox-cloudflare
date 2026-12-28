# NORTH STAR: bsv-messagebox-cloudflare

## The sentence
For two people or apps that must reach each other when one of them is away: a message the relay says it sent is kept until its recipient takes it, or until the time its box is set to expire, it is handed to no stranger, one fee payment serves one send, at the fee the recipient or the relay set, and the reference's own clients work unchanged.

## Who it must never fail
- The sender: never told "sent" for a message that was not stored, and one fee payment serves one send.
- The sender whose fee payment is large: it may be uploaded first and named in the send, and past the relay's size limit the answer says so by name.
- The sender who meets a full inbox or their own send limit: always told which one, by name.
- The recipient: never loses a message they have not acknowledged, unless its box is set to expire, and never has their box listed or emptied by anyone else.
- The connected recipient: never put in another person's room.
- The one who set a fee, or blocked a sender: never has a message stored past that choice.
- The app's author: never needs a client written for this relay alone. The operator: never left with an unpaid fee that no record shows.

## What it is held to
- BRC-103/104 sign-in (each side proves who it is) and BRC-29 (the payment). The references are `message-box-server`, `message-box-client` and `authsocket` in `bsv-blockchain/ts-stack`.
- The shared payment vectors, `tests/vectors/brc29-payment-vectors.json`; for what a fee payment's scripts may do, the node's rules in `Calhooon/bsv-script-lean`.
- Differences are written in `README.md` and `CLAUDE.md`.

## The tests a change must pass
1. A stored message is in its box's listing, after a restart too, until it is acknowledged: `cargo test mailbox::tests`.
2. One fee payment serves one send, and the same send again gets the same answer: `cargo test --test handoff_at_rest`.
3. A fee that is short, or a missing header service (the source of block headers), is refused: `cargo test payments::`.
4. No identity joins a room that is not its own: `cargo test validate_room_owned`.

## What winning looks like, read from outside
Where this repository is going, each line to be read from outside:
- It builds on the current line of `bsv-rs`, the key library, and a public build line shows that production runs the newest release.
- The shared vectors agree (`cargo test --test conformance_brc29`), and a small change lands in minutes, read from its pull request's times.
- The reference's own client sends, lists, listens and acknowledges unchanged in the hosted checks.
- Its differences from the reference are on one page.
- Time from a send to its "sent" answer, and from that answer to a connected recipient's screen: timed by a two-client run.
- Messages answered as sent and missing from the listing: none, counted by the same run.
- Sends and acknowledgments the relay turned away for its own reasons, under load: counted by a load run.

## What it never does
- Its answer to a send says "sent", never "delivered" or "read", when it knows only "stored".
- It never calls a payment invalid when the limit or the fault is its own: the answer is "not judged", and why.
- It never drops a message to make room; it refuses the new one and tells the sender. One exception: a kind of box the operator sets to expire loses old messages, taken or not. `/listTranscript` says so.
- It checks the fee payment and nothing else on the chain. A broadcaster's word is a hint, never a chain fact.
