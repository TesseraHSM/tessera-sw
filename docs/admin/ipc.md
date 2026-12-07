<!--
Copyright (c) Microsoft Corporation.
Licensed under the MIT License.
-->

# Inter-Core Messages

The messages the admin core exchanges with the security processor (SP) and
the HSM core. The messages are encoded in
`fw/admin/plat/uno/pal/src/msg.rs`, the channels are in `chan.rs`, requests
are decoded in `ipc.rs` (same folder), and the ring and doorbell mechanics
are in `fw/admin/plat/uno/drivers/ipc`.

## Message format

A message is 16 little-endian 32-bit words (64 bytes). Word 0 is the
header:

| Bits | Field |
|---|---|
| 6:0 | Opcode |
| 7 | Response flag |
| 15:8 | Tag |
| 19:16 | Status (in responses) |
| 31:24 | Payload length in bytes |

The payload starts at word 1. Words the payload does not use are zero.

## Channels

Messages travel in single-producer, single-consumer rings in the IO shared
SRAM (`0x6100_0000`; offsets below). A producer writes a 64-byte slot,
advances its producer index (PI) and rings a doorbell descriptor of the
interrupt controller with the new PI. The descriptors the admin core enabled
pend its IPC interrupt (128, interrupt block 0). The ring indices are the
truth; a doorbell only wakes the consumer, and the admin core also re-polls
its rings every 100 ms. Every ring has two slots and holds one message at
a time.

| Channel | Request ring | Reply ring | Doorbells |
|---|---|---|---|
| Admin → HSM | Slots `0x7014`, PI `0x7004`, CI `0x7008` | Slots `0x7094`, PI `0x700C`, CI `0x7010` | Request 30, reply 31 |
| HSM → admin | Slots `0x7EAC`, PI `0x7EA8`, CI `0x7EA4` | Slots `0x7F34`, PI `0x7F30`, CI `0x7F2C` | Request 12, reply 13 |
| Admin → SP | `0x7114` | `0x719C` | Request 20, reply 21 |
| SP → admin | `0x7334` | `0x73BC` | Request 22, reply 23 |
| SP → admin, stop interface | `0x7FB4` | `0x803C` | Request 8, reply 9 |
| PCIe reset event to the HSM | — | — | Event 28, acknowledgement 29 |

An SP ring is one region: the consumer index (CI) at offset 0, the PI at 4
and the two slots from 8. The PCIe reset event has no ring: the doorbell
carries the event value itself.

### Requests the admin core sends

- A channel has one request in flight: the tasks that use it take turns.
- Each request gets a fresh tag from a per-channel counter that skips 0.
- Replies left over from earlier requests are discarded before a request
  is sent. If the request ring is full (the peer still holds an earlier
  request that timed out), the admin core retries until the request's
  timeout.
- The reply is the first message on the reply ring with the response flag,
  the request's opcode and the request's tag; other messages are
  discarded. Its status is the result. No reply within the timeout is a
  timeout ([Timeouts](#timeouts)).
- A [DOE](#doe) or [Firmware Update](#firmware-update) request that got
  no reply in time is remembered until its late reply turns up among the
  discarded messages: the SP works in the request's buffer until it
  replies.

### Requests the admin core serves

Each channel's requests are served one at a time, in order. A reply goes on
the reply ring, followed by the reply doorbell; if the reply ring is full,
the reply is dropped and a warning logged. Unless stated otherwise, a reply
is the request's header with the response flag and the status set, and no
payload.

## Status codes

| Status | Meaning |
|---|---|
| 0 | Success |
| 1 | Not supported |
| 2 | Invalid field |
| 3 | Function not enabled |
| 4 | Timeout |
| 5 | Failed |
| 7 | Deferred: the requester retries later |

## Messages from the SP

### Start-up handshake

State Change, opcode `0x00`, on the SP → admin channel. Payload byte 0 is
the state:

| State | Meaning | The admin core |
|---|---|---|
| `0x0A` | Prepare release | Waits for the HSM to finish its initialization and tells it to boot normally |
| `0x0B` | Release | Tells the HSM to start and waits for it to run |

The reply echoes the request (payload included) with the response flag and
status 0 (done) or 5 (failed). The handshake ends only with a successful
Release; after a failed one the SP reboots the device. Other requests during
the handshake get status 1. See [Start-up](README.md#start-up).

### Shutdown

Opcode `0x42`, on the SP → admin channel, sent before an impactless
firmware update ([flow](flows.md#impactless-firmware-update)).

| Word | Field |
|---|---|
| 1 | Drain time the SP allows, in ms (at most 60 000) |

The payload length must be 4. The reply has opcode `0x42`, the response
flag, the SP's tag, payload length 4 (the payload itself zero) and the
status:

| Status | Meaning |
|---|---|
| 0 | Ready for the update |
| 4 | Host IO did not drain in time |
| 5 | The HSM refused to shut down or did not reply, or a PCIe reset came before the reply |

A malformed Shutdown gets status 2. After start-up, any other request on
this channel gets status 1.

### Stop Interface

Opcode `0x43`, on the stop-interface channel
([flow](flows.md#stop-interface)).

| Word | Field |
|---|---|
| 1 | VFs 0 to 31 (bit *n* = VF *n*) |
| 2 | VFs 32 to 63 |
| 3 | PF: 1 to include it, 0 not to |

The payload length must be 12, word 3 at most 1, and the response flag
clear. The reply has opcode `0x43`, the response flag, the SP's tag,
payload length 12 (the payload itself zero) and the status: 0 once every
listed function is stopped, 5 if any of them did not drain or was not
disabled in time. A malformed request gets status 2.

## Messages to the SP

### DOE

Opcode `0x40`, on the admin → SP channel. The SP processes the DOE request
in the DOE buffer and writes its response there
([flow](flows.md#doe-mailbox)).

| Word | Field |
|---|---|
| 1 | Address of the DOE buffer: `0x6100_6000` (4 KB) |

Payload length 4. A reply with status 0 means the response is in the
buffer; any other status, or no reply within 5 s, makes the admin core
report a mailbox error to the host. The 5 s include the wait for the
channel: a request that does not get it in time is not sent. After a request
that got no reply, the admin core keeps the mailbox busy and leaves the
buffer alone until the late reply comes.

### TDISP Interrupt

Opcode `0x49`, on the admin → SP channel
([flow](flows.md#tdisp-notifications)).

| Word | Field |
|---|---|
| 1 | Source: 0 TDISP error, 1 IDE stream insecure, 2 FLR, 3 PERST# deasserted, 4 PERST# asserted |
| 2 | TDISP error: VFs 0 to 31 whose TDISP state moved to ERROR |
| 3 | TDISP error: VFs 32 to 63 |
| 4 | TDISP error: 1 if the PF's did |
| 5–9 | TDISP error: interrupt status and the four captured configuration-request registers. IDE: the IDE interrupt status in word 5. FLR: word 5 is 1 if a PF FLR is among the FLRs reported (the SP then drops a native firmware update the host left unfinished), 0 for VF FLRs only |

Payload length 36. Words that do not apply to the source are zero. The
reply's status is only logged when it is not 0.

### Firmware Update

Opcode `0x4E`, on the admin → SP channel: a firmware-update command of the
PF, which the SP carries out ([commands](commands.md#native-firmware-update-0x02-0x10-0x11-0xc00xc2),
[flow](flows.md#native-firmware-update)). The command's data is in the
firmware-update buffer, `0x6101_BC60` (4 KiB, the page after the host DMA
bounce buffer in the admin DMA buffer), which the SP reads or fills.

| Word | Field |
|---|---|
| 1 | Function: 64 (the PF) |
| 2 | The admin opcode (`0x02`, `0x10`, `0x11`, `0xC0`–`0xC2`), or `0xFE` to poll a Commit in progress |
| 3 | CDW10 |
| 4 | CDW11 |
| 5 | Address of the buffer, 0 when there is no data |
| 6 | Data length in bytes, 0..=4096 |
| 7 | Status: 0 in the request; in the reply, the command's NVMe status, or `0xFFFF` while a Commit is still programming |
| 8 | Result: 0 in the request; in the reply, the completion's DW0 (the SP's detail code) |

Payload length 32. The reply echoes the request with the response flag and
words 7 and 8 filled in; a reply whose status is not 0, or whose payload
length, function or opcode differ, is an error (the command gets *Internal
error*). The SP takes the buffer only within `0x6101_AC58..0x6101_FC58`.
The time limit includes the wait for the channel. After a request that got
no reply, the admin core refuses firmware-update commands until the late
reply comes, since the SP may still be using the buffer.

## Messages to the HSM

### State Change

Opcode `0x00`, payload length 1, sent during the
[start-up handshake](#start-up-handshake). Payload byte 0 is the state: 3
(boot normally) or 6 (start). The admin core waits up to 1 s for the
acknowledgement, status 0.

### PFN Enable/Disable

Opcode `0x05`, payload length 2.

| Byte | Field |
|---|---|
| 0 | Function (wire index: VF *n* = *n*, PF = 64) |
| 1 | Action: 0 disable, 1 enable, 2 migrate |

| Action | Sent for |
|---|---|
| Enable | A controller enable; a VF Restore |
| Disable | A controller disable; a Set Resource Count or VF Save of a ready VF; a VF FLR of a ready VF; each function of a Stop Interface; undoing an enable whose admin queues could not be created, or a VF Restore that failed; again, at the function's next change, for a partition [left enabled](flows.md#partitions-left-enabled) |
| Migrate | An NVM subsystem reset |

Status 0 accepts. For an enable, any other status keeps the controller not
ready. The HSM refuses to enable a VF that has no resources yet; it accepts
the PF's enable before its Set Resource.

### Set Resource

Opcode `0x7F`, payload length 33, sent by Set Resource Count: for a changed
resource count, for an unchanged nonzero one with a VM launch GUID the HSM
has not confirmed for the function (a new VM, which the HSM binds), and
again after a request the HSM did not confirm.

| Bytes | Field |
|---|---|
| 0–15 | Resources of the function: bit *i* = resource *i*, a 128-bit little-endian bitmap. For a smaller count, the resources it keeps; it gives up the others once the HSM accepts |
| 16 | Function (wire index) |
| 17–32 | VM launch GUID, from CDW12–CDW15 of the command |

Status 0 accepts; anything else fails the command.

### Shutdown

Opcode `0x42`, payload length 4, sent once host IO has drained for an
impactless firmware update.

| Word | Field |
|---|---|
| 1 | The drain budget left, in ms |

The admin core waits for the reply for the same time, the wait for the
channel included. Status 0: the HSM is ready for the update.

### PCIe reset event

Not a message: the admin core rings doorbell 28 with the event value, and
the HSM rings doorbell 29 once it has released its partitions.

| Value | ASCII | Event |
|---|---|---|
| `0x524C_4650` | `PFLR` | PF function-level reset |
| `0x5453_5250` | `PRST` | PERST# asserted |

## Requests from the HSM

### RNG Self-Test Prepare and Done

Opcodes `0x4C` (Prepare) and `0x4D` (Done), tag `0x52`, no payload
([flow](flows.md#rng-self-test-quiesce)).

| Request | Status | Meaning |
|---|---|---|
| Prepare | 0 | Host IO to the HSM is quiesced; run the test |
| Prepare | 7 | Not now; retry later |
| Done | 0 | Host IO resumed |
| Done | 2 | No quiesce was in progress |

A request with another tag or a payload gets status 2.

### Trigger Crash

Opcode `0x47`, a test hook, payload length 8.

| Word | Field |
|---|---|
| 1 | Kind of crash: 1 hard fault, 2 explicit failure, 3 panic, 4 hang (the heartbeat stops); any other value is a hard fault |
| 2 | Target core: 0, the admin core |

The admin core replies with status 0, then crashes (or, for kind 4, hangs).
A request with another payload length or target core gets status 2.

### Negative Self-Test

Opcode `0x48`, a test hook, payload length 4. Word 1 is the ID of a
self-test to make fail: the HSM sends the IDs it assigns to the admin core
when the host asks for a negative self-test. The admin core runs no
self-tests, so it replies with status 1, and the HSM fails the host's
request. Word 1 of the reply carries the ID back, which the HSM checks. A
request with another payload length gets status 2.

### Other requests

A request with the response flag set gets status 2; any other opcode gets
status 1.

## Shared status words

| Word | Location | Meaning |
|---|---|---|
| Liveliness | Admin DTCM `0x2003_FB00` | The admin core writes 1 every 250 ms; the SP reads and clears it, and a word still clear at its next check means a hung core |
| Crash dump | Admin DTCM `0x2003_FB04`, 1 KB | Written when the admin core crashes, read by the SP |
| HSM boot status | Shared SRAM `0x7000` | 2: the HSM is initialized and waits for the handshake; 3: it runs |
| Negative self-test request | Shared SRAM `0x110C` | Validation builds: a request the SP stores before a reset (test ID in bits 15:0, health-test kind in bits 18:16, core in bits 26:24), 0 for none. The admin core takes it at start-up, leaving 0 |
| Negative self-test selection | HSM DTCM `0x2003_F834` (global `0x6063_F834`) | Validation builds: the self-test the HSM makes fail, `0xFFFF_FFFF` for none. The admin core writes it at start-up: the test ID of a request for core 1 (the admin core) that is not a health test and is a self-test ID the HSM knows (0 to 76), else none |

A crashing core notifies the others with TCON wakeup timer 1 (see
[Faults](README.md#faults)).

## Timeouts

| Exchange | Limit | When it runs out |
|---|---|---|
| HSM boot status 2, then 3 (handshake) | 2 s each | The handshake step fails |
| HSM acknowledgement of a State Change | 1 s | The handshake step fails |
| HSM reply to PFN Enable/Disable: controller enable, controller disable, NSSR | What is left of 10 s from the start of the change, the waits for the drain (disable) and the channel included; an enable's undo, or a disable sent before it, shares the time | Enable: the controller stays not ready. Otherwise logged; the flow goes on. An enable without a reply or an unconfirmed disable leaves the partition [left enabled](flows.md#partitions-left-enabled) |
| HSM reply to PFN Enable/Disable: a partition left enabled, when `CC.EN` is cleared on a controller that is not ready or at a VF's Set Resource Count; undoing a VF Restore | 10 s, the wait for the channel included | Logged; the partition stays left enabled |
| HSM reply to PFN Enable/Disable: VF FLR | 10 s | Logged; the flow goes on, and the partition is left enabled |
| HSM reply to PFN Enable/Disable: stop interface | What is left of 1.1 s per function, the waits for the function's lock, its drain and the channel included | Logged; the reply to the SP is status 5 |
| HSM reply to PFN Enable/Disable: VF Restore | 10 s | VF Restore fails |
| HSM reply to Set Resource | 25 s | Set Resource Count fails |
| HSM reply to Shutdown | The drain budget left, the wait for the channel included | The update fails (status 5 to the SP) |
| HSM acknowledgement of a PCIe reset event | None | A warning every 10 s; the reset waits for it |
| HSM's RNG self-test Done, after the Prepare reply | 5 s | The admin core enters the FIPS error state, host IO still paused |
| SP reply to DOE | 5 s, the wait for the channel included | Mailbox error to the host; if the request was sent, the mailbox stays busy until the late reply |
| SP reply to TDISP Interrupt | 30 s, plus 1.2 s per function of a TDISP error | Logged |
| SP reply to Firmware Update | 30 s, the wait for the channel included (a Prepare erases the SP's staging area first) | The command gets *Internal error*; if the request was sent, firmware-update commands are refused until the late reply |
| SP ending a Commit (polled every 250 ms) | 120 s | The Commit gets *Internal error* |

Each limit starts once the request has its channel, unless the table says
the wait for the channel is included; retries while the peer's request ring
is full count against it. A channel carries one request
at a time, so a request first waits until the channel is free, possibly
behind several others: a Set Resource alone can hold the HSM channel for up
to 25 s. The PCIe reset event does not use a message channel.

The peers have limits of their own. The SP allows 500 ms for each
handshake answer and 1.2 s per function for a stop interface. The HSM
allows 30 s for each reply to an RNG self-test request.
