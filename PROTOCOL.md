# SoftBlogChat protocol 1

This document describes client wire protocol 1 and relay transport 1, implemented in Windows client 0.4.0 and Linux relay 0.2.4. Both retain wire version 1. This server repository contains no Windows GUI. An Android client can be implemented independently using this specification and negotiated optional features.

Client 0.1.1 keeps wire protocol version 1. Local discovery also probes the chat TCP port in small directly connected IPv4 networks (/22.../32), and a user may connect to one explicit endpoint. Do not mistake this fallback for a protocol change. Ignore own local listening endpoints before probing. If a different endpoint presents the same device certificate identity as the local client, report a copied profile and require a separate identity on the other device. Changing display names cannot fix this conflict.

Client 0.1.2 adds local unread counts and notifications. These do not introduce read receipts or any new wire frames. Marking a conversation read updates only that device's local state; a delivered-message ACK is still not proof of human reading.

## Discovery and transport

Default UDP port 45871, IPv4 broadcast or directed beacon. ASCII datagram: `SoftBlogChat/1 45872` (the number is the actual listening TCP port). A beacon contains no profile, fingerprint or messages and is only a hint to attempt TLS hello at the UDP source address. Verify identity through the TLS connection, never through a beacon.

Default TCP port 45872. Each connection carries one request/response transaction. TLS minimum 1.2, TLS 1.3 allowed; both endpoints must present device certificates and prove possession of the private key. Certificates are self-signed. Identity is lowercase hex SHA-256 of the exact DER certificate, 64 characters. Preserve the certificate with the key: generating a new certificate with the same key still changes this identity. Private payload must be sent only after the peer's certificate identity matches the intended contact. Initial hello accepts a new identity; human verification is out of band. This is device identity, not a certificate authority or public account name.

Windows uses bundled OpenSSL through memory BIOs. Linux uses .NET SslStream with the system TLS implementation; Windows C-long P/Invoke declarations are never used on Linux.

## Framing

All JSON frames: signed 32-bit positive byte length, big-endian, followed by exactly that many UTF-8 bytes. Maximum frame: 524288 bytes. JSON names use PascalCase; .NET parser also accepts other casing. Extra fields may be ignored. All requests use Version=1 and a 32-character GUID string in N format (no hyphens). Times are ISO-8601 DateTimeOffset strings. Reply ACK is sent only after local persistence.

Common request fields:

| Field | Type | Meaning |
| --- | --- | --- |
| Version | integer | Must equal 1 |
| Kind | string | hello, room, room-update, message or message-change |
| Id | string | Unique operation/message GUID N |
| Name | string | Current advertised name, 1-60 characters |
| Avatar | string | Base64 small PNG or empty; up to 180000 characters |
| Port | integer | Sender's actual listening TCP port |
| Time | string | Sender's ISO timestamp |

Hello: send common fields with Kind=hello. Reply: `{"Status":"ok","Error":"","Profile":{...}}`, where Profile is the other endpoint's hello envelope. Sender identity is always taken from its TLS certificate, never from JSON. Persist contact by certificate identity; advertised names/avatars must not replace local aliases/avatar overrides.

Room: Kind=room, Room contains Id (GUID N), Name (1-80 characters), OwnerId and Members (list of SHA-256 identities, 2-64 distinct members). The authenticated sender must equal OwnerId; sender and receiver must both appear in Members. Legacy room invitations use Revision=0. Without the optional room-updates-v1 feature composition remains immutable. Existing rooms cannot be replaced with another owner; see optional membership updates below. Receiver ACKs after saving. The owner's persistent outbox places the room invitation before that peer's group messages.

Message: Kind=message; Text up to 16000 characters; RoomId empty for direct message or room GUID N for group. For direct messages, receiver assigns the chat to the authenticated sender. For groups, receiver must already know the room and both sender and receiver must be members. Messages are fanned out directly to each recipient using separate pinned TLS connections. There is no group history replication or routing through another member.

## Attachments

Message fields FileName, FileSize (signed 64-bit nonnegative length), FileHash (64 hexadecimal SHA-256 characters). FileName empty means no attachment and FileSize must be zero. Per-file limit is 209715200 bytes (200 MiB). JSON does not contain the file body.

1. Sender sends the message frame with metadata.
2. Receiver validates sender/membership/size and asks the local user to accept (unless explicitly configured for automatic reception).
3. Receiver sends framed `{"Status":"ready"}` or `{"Status":"rejected"}`.
4. After ready, sender streams exactly FileSize raw bytes through the same TLS stream. No additional file framing.
5. Receiver writes a temporary .part file, checks SHA-256, moves it to an attachment path it controls, saves the message, then sends final `{"Status":"ok"}`.

Never execute, auto-open or use the remote filename as a path. New received files use a SHA-256 prefix bound to authenticated peer, chat and message GUID; remove path components/invalid characters and preserve the original filename only as display metadata. Images are displayed locally as bounded raster previews; original files remain downloadable. Current image formats: PNG, JPEG, GIF (static), BMP.

## Optional client features (0.3.0)

Version remains 1 and relay transport remains 1. Hello and its Profile reply advertise Features, at most 16 ASCII names of 1-32 characters. Missing Features means an older client. Only authenticated hello updates stored capabilities; an ordinary message must not downgrade them. Currently advertised: room-updates-v1, file-resume-v1 and message-changes-v1 (0.3.1).

### Membership updates

Only the immutable owner may send Kind=room-update with the complete Room snapshot: Id, Name, OwnerId, Members (1-64 distinct certificate identities including owner), Revision (positive, increasing). An edit requires every old/new affected peer to support room-updates-v1. Queue the snapshot to the union of old/new members, including removed recipients, before queued messages. Same revision must have identical name/membership; older revisions ACK without downgrading. A recipient excluded from an unknown group may retain the snapshot as a removal record.

Group messages include RoomRevision (default 0). Both sender and receiver must currently be members and the revision must match; a mismatched revision returns busy for later retry. Current membership is rechecked before final persistence. Membership edits cancel active room streams; queued messages to removed recipients are pruned. Existing pending messages keep their original recipients, never adding new members or replicating past history. Removed members retain their local history. This decentralized system cannot instantly update offline devices, erase previous data or promise instantaneous global revocation.

### Resumable files

Use FileProtocol=1 only after peer hello advertises file-resume-v1. Protocol0 retains the raw legacy exchange described above. For protocol1:

1. Receiver binds accepted metadata and a .part file to SHA256(peer + LF + chat + LF + message Id). Metadata includes name, size, full hash, text, revision and timestamp; inconsistent repeated offers fail without replacing an accepted partial. A strictly newer authenticated message revision may change only the caption/EditedAt, keeping original time and file identity, without invalidating consent or resume. Consent is persisted before streaming.
2. Receiver replies ready with Offset (0..FileSize) and PrefixHash (SHA256 of exactly Offset bytes; empty at 0).
3. Sender verifies the offset and its cached source prefix. It sends a framed FileStart {Offset} choosing the offered offset or 0 if the prefixes differ. No other offset is legal.
4. Receiver seeks/truncates to the selected offset; sender streams exactly FileSize-Offset raw bytes. Interrupted accepted partials survive reconnection/process restart. Neither peer announces successful delivery before final validation.
5. Receiver flushes the file, checks full SHA256, copies to its controlled final path, then atomically persists the message/unread state before ACK. Failure rolls back in-memory history as well, so a failed save cannot turn the next retry into a false duplicate ACK. The accepted partial is removed after durable persistence. Bad full SHA256 truncates the partial to zero for the next retry.

Progress is local only (per recipient for group fanout); no extra public relay command is introduced. Outgoing cancellation removes the persistent queue and cancels any in-flight attempt; a late response must not recreate it.

### Message changes (0.3.1)

Kind=message-change requires peer capability message-changes-v1, both before queuing and after the per-attempt authenticated hello. Fields: TargetId (original message GUID N), MessageRevision (positive increasing integer), Text (complete replacement, <=16000 characters), DeleteMessage (boolean), Time (change timestamp), OriginalTime (original timestamp for unknown deletion tombstones), RoomId/RoomRevision for groups. The operation has its own new Id. Attachments are forbidden in changes; only their captions can be edited. Empty text is allowed only when the existing message has an attachment. Deletion requires empty Text.

Scope every lookup to authenticated sender certificate + chat + TargetId. An actor cannot mutate another sender's message. An unknown edit returns busy for retry after original delivery. A deletion received before its original creates a hidden durable tombstone, without unread/notifications; a late original receives duplicate without restoring content or streaming its attachment. An existing deletion is terminal even against a higher revision. An older edit ACKs without rolling back; same revision must match text and timestamp. Save and in-memory rollback precede ACK, including deletion and unread changes.

Senders persist original recipient certificate IDs as ChatMessage.Audience. Group changes target only original recipients who remain current members; both sender and receiver must remain members of the synchronized room revision. No edit may send old history to newly added members. Legacy private audiences are the direct peer; legacy group audience can be reconstructed only while Room.Revision=0. Otherwise an edit of that old record is rejected locally. Blocked/incompatible recipients prevent a new local mutation, with an actionable error.

Coalesce older queued mutations into the latest full snapshot. Queued originals include the latest Text, MessageRevision and EditedAt so a first delivery can already display the corrected text. Original Time, file identity and body remain unchanged. A queued deletion removes original sends, cancels in-flight streams and replaces them with tombstones. Recheck existing message identity at final receive commit to avoid races between original/file completion and concurrent deletion. Attachments of deleted messages are hidden; this is not secure erasure of cached files or copies saved outside the chat.

Only a new original raises MessageReceived/unread. Edits update history/search without sound or increment. Deleting a tracked unread message decreases its counter; legacy per-chat unread counts are reconstructed into recent incoming-message flags at profile load. Hidden tombstones are excluded from visible history/search. GUI render/search revisions update on changes; deleted messages expose no text copy, attachment preview, download or edit action.

## Delivery and replay

Completed replay: receiver sends `{"Status":"duplicate"}` before any attachment body. Deduplicate by message Id, authenticated sender and chat. Concurrent reception of the same Id may return busy; sender retains the queue. Rejected removes this recipient from the pending queue; message status indicates rejection. An unknown/invalid packet, unauthorized group or failed file hash terminates the connection without an ACK. Never treat EOF as delivery confirmation.

Sender persists message, attachment copy and per-recipient outbox before transmission. Retries occur every 15 seconds and after discovery/sends. Offline delivery requires sender and receiver to be online at the same time. A lost ACK may repeat a request; it must not create a second visible message. No read receipt is defined. Text timestamps come from the sender; there is no clock synchronization or total group ordering.

## Relay transport 1

Default relay TCP port: 45873. The outer connection requires mutual TLS. The client pins the server DER certificate SHA-256 before sending credentials; the relay identifies the device by its TLS certificate. Both outer and inner TLS require TLS 1.2 or newer. The exact client frame and attachment protocol above runs unchanged inside a new mutually authenticated TLS stream between the two devices. The relay copies these encrypted bytes without terminating that inner TLS.

Outer frames use the same big-endian length and 512 KiB limit as Wire, but RelayPacket has Version=1 and its own commands (no chat message Id requirement). Kind is a case-sensitive string. Unspecified fields default to empty. Profiles in relay commands contain only Name and Port; Avatar must be empty. Actual avatars are exchanged by the inner hello, preserving existing local aliases and overrides.

| Kind | Direction | Required fields / response |
| --- | --- | --- |
| login | client to relay | Password (12-128 characters), Profile; reply welcome with a random 64-character lowercase hex Token, or error with Error text |
| poll | client to relay on control connection | Current Profile; reply peers with Peers and Invitations |
| peers | relay to client | Peers = [{Id, Name, Port}]; Invitations = [{Ticket, PeerId}]; excludes the requesting device |
| connect | new client data connection to relay | Token and PeerId of recipient; wait for ready |
| join | new recipient data connection to relay | Token and Ticket from its next poll; wait for ready |
| ready | relay to each paired socket | Framed response ends the outer command protocol; next bytes belong to inner TLS |

The control connection is polled every two seconds, with a 20-second server idle deadline. Polling is sequential so a client does not concurrently read/write a single Windows native TLS object. Data connections are separate. Token is random, memory-only, and tied to the same TLS device certificate as the login connection. The connecting device cannot use another device's token. Duplicate device logins are rejected while the first control connection remains active.

Each connect creates a random ticket bound to sender and recipient. Only the authenticated recipient session may join that ticket, once. Pairing expires after 35 seconds. At most eight queued invitations per recipient and four times MaxClients pending tickets are allowed. A tunnel has a twelve-minute lifetime; current client transactions have a ten-minute deadline. Socket buffers provide backpressure; no file is spooled on the relay.

After ready the sender starts inner TLS as client and the recipient as server. The sender requires the intended contact's exact certificate identity; the recipient requires the inviting device's exact identity. Only after inner authentication do clients exchange hello, room, room-update, message or message-change frames. A successful outer login or a forged profile cannot substitute for possession of the inner device key. The server sees names, device identities, IP addresses, timings and traffic volume. It does not get inner session keys, message text, attachment contents or avatars. First-contact human identity still requires out-of-band verification.

The server persists only its own certificate/key and configuration, including a salted PBKDF2-HMAC-SHA256 password verifier (600000 iterations, 32-byte salt and output). Runtime peers, tokens and tickets are memory-only. MaxClients defaults to 128 and is configurable up to 256; concurrent accepted sockets are capped at 512, with a ten-second TLS/header deadline. Failed password attempts are limited per source IP and PBKDF2 work concurrency is bounded. A shared server password is a membership gate, not a substitute for checking contact identities.

Presence is separate from cached direct endpoints; a relay-discovered contact need not expose an inbound socket. The client prefers a recently verified direct route, then uses relay when available. Sender outboxes survive server outages and are retried after reconnect. The server has no offline mailbox or history synchronization. Group membership and replay handling remain enforced at the clients.
