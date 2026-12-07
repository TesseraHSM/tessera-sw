<!--
Copyright (c) Microsoft Corporation.
Licensed under the MIT License.
-->

# Admin Commands

The admin commands the admin core serves on the admin queue of every
function. The handlers are in `fw/admin/core/src/cmd/` and
`fw/admin/core/src/lm.rs`; the processing of a command (delivery,
completion, one command in flight per function) is described in
[Flows](flows.md#admin-command-processing).

## Conventions

- A command is a 64-byte submission queue entry: the opcode in byte 0, the
  command identifier in bytes 2–3, the data pointer PRP1 in bytes 24–31,
  and command dwords 10 to 15 (CDW10–CDW15). PRP2 is not used: a data
  buffer must be physically contiguous.
- The completion carries dword 0 (DW0), whose meaning depends on the
  command (0 unless stated), and the status.
- Functions are named by controller id: 0 for the PF, *n* + 1 for VF *n*.
  Commands that act on another function take its controller id in CDW10.
- A command of a function whose controller is not ready gets no completion.
  A command whose controller is disabled or reset after it was fetched and
  before it takes its target's lock is dropped: it does not act and gets
  no completion. The completion of a command that runs while its controller
  is disabled or reset is dropped as well.
- A copy to or from host memory (Identify, VF Save, VF Restore, the
  firmware-update commands) runs under the lock of the function whose
  memory it is (VF Save and VF Restore copy to and from the PF's), so it is
  over before that function is disabled or reset and the host can reuse
  the buffer.
- Checks are listed in the order the firmware makes them; the first that
  fails gives the status.

## Command summary

| Opcode | Command | Issued by | Summary |
|---|---|---|---|
| `0x00` | [Delete I/O Submission Queue](#delete-io-submission-queue-0x00) | Any function | Deletes an IO submission queue |
| `0x01` | [Create I/O Submission Queue](#create-io-submission-queue-0x01) | Any function | Creates an IO submission queue |
| `0x02` | [Get Log Page](#native-firmware-update-0x02-0x10-0x11-0xc00xc2) | PF | Firmware slot information (from the SP) |
| `0x04` | [Delete I/O Completion Queue](#delete-io-completion-queue-0x04) | Any function | Deletes an IO completion queue |
| `0x05` | [Create I/O Completion Queue](#create-io-completion-queue-0x05) | Any function | Creates an IO completion queue |
| `0x06` | [Identify](#identify-0x06) | Any function | Returns the controller data structure |
| `0x09` | [Set Features](#get-features-0x0a-and-set-features-0x09) | Any function | Returns the queue counts; changes nothing |
| `0x0A` | [Get Features](#get-features-0x0a-and-set-features-0x09) | Any function | Queue counts, runtime capabilities |
| `0x10` | [Firmware Commit](#native-firmware-update-0x02-0x10-0x11-0xc00xc2) | PF | Activates the downloaded image at the next reset (SP) |
| `0x11` | [Firmware Image Download](#native-firmware-update-0x02-0x10-0x11-0xc00xc2) | PF | Passes a piece of the image to the SP |
| `0xC0`–`0xC2` | [Firmware Prepare, Capabilities, Status](#native-firmware-update-0x02-0x10-0x11-0xc00xc2) | PF | Starts an update; the SP's update capabilities and progress |
| `0xC3` | [Set Resource Count](#set-resource-count-0xc3) | PF | Assigns queue resources to a function |
| `0xC4` | [Get Resource Count](#get-resource-count-0xc4) | Any function | Returns a function's resource count |
| `0xC5`–`0xC9` | [VF Prepare, Stop, Start, Save, Restore](#vf-live-migration-0xc50xc9) | PF | VF live migration |

Any other opcode gets *Invalid Command Opcode*.

## Status codes

The status is the 15-bit status field written to bits 31:17 of completion
dword 3 (bit 16 is the phase tag). Every error status has Do Not Retry
(DNR, bit 14) set.

| Value | SCT | SC | Status |
|---|---|---|---|
| `0x0000` | 0 | `0x00` | Successful completion |
| `0x4001` | 0 | `0x01` | Invalid Command Opcode |
| `0x4002` | 0 | `0x02` | Invalid Field in Command |
| `0x4004` | 0 | `0x04` | Data Transfer Error |
| `0x4007` | 0 | `0x07` | Internal error (this device reports internal errors with SC `0x07`) |
| `0x4100` | 1 | `0x00` | Completion Queue Invalid |
| `0x4101` | 1 | `0x01` | Invalid Queue Identifier |
| `0x4102` | 1 | `0x02` | Invalid Queue Size |
| `0x4108` | 1 | `0x08` | Invalid Interrupt Vector |
| `0x410C` | 1 | `0x0C` | Invalid Queue Deletion |

The firmware-update commands also complete with the statuses the SP gives
them, unchanged: for example `0x010B` (Firmware Activation Requires
Conventional Reset, a Commit's success), `0x400C` (Command Sequence Error),
`0x4107` (Invalid Firmware Image), `0x4113` (Firmware Activation
Prohibited), `0x4114` (Overlapping Range) and `0x4006` (Internal Error).

## Queue identifiers

IO queue ids map onto the resources the function owns, in table order:
HSM queue *q* (1..=65) is on the function's (*q* − 1)-th resource, and
fast-path queue *q* (256..=385) on its ((*q* − 256) / 2)-th resource, even
ids on the even pair and odd ids on the odd pair. An id outside these
ranges is an invalid queue identifier; an id beyond the function's resource
count is an internal error. A submission queue's completions go to the
completion queue with the same id. See
[Resources](README.md#resources).

## Create I/O Completion Queue (0x05)

| Field | Bits | Meaning |
|---|---|---|
| PRP1 | | Queue base address (physically contiguous) |
| CDW10 | 15:0 | QID |
| CDW10 | 31:16 | QSIZE: entries, 0-based |
| CDW11 | 0 | PC: physically contiguous, must be 1 |
| CDW11 | 1 | IEN: interrupts enabled |
| CDW11 | 31:16 | IV: interrupt vector |

| Check | Status |
|---|---|
| PC is 0 | Internal error |
| PRP1 is not dword aligned (bits 1:0 not 0): the queue controller ignores those bits | Invalid Field in Command |
| QSIZE is 0, or above 1023 (`CAP.MQES`) | Invalid Queue Size |
| QID is 0 | Invalid Queue Identifier |
| IEN is 1 and IV is outside 1..=15 (QID 1..=255) or 16..=31 (QID 256 and up) | Invalid Interrupt Vector |
| QID names no queue of the function | Invalid Queue Identifier or internal error (see [Queue identifiers](#queue-identifiers)) |
| The completion queue exists | Internal error |
| The queue controller refuses the queue | Internal error |

## Create I/O Submission Queue (0x01)

| Field | Bits | Meaning |
|---|---|---|
| PRP1 | | Queue base address (physically contiguous) |
| CDW10 | 15:0 | QID |
| CDW10 | 31:16 | QSIZE: entries, 0-based |
| CDW11 | 0 | PC: physically contiguous, must be 1 |
| CDW11 | 31:16 | CQID |

| Check | Status |
|---|---|
| PC is 0 | Internal error |
| PRP1 is not dword aligned (bits 1:0 not 0): the queue controller ignores those bits | Invalid Field in Command |
| QSIZE is 0, or above 1023 (`CAP.MQES`) | Invalid Queue Size |
| CQID is 0 | Completion Queue Invalid |
| QID is 0 | Invalid Queue Identifier |
| CQID is not QID | Completion Queue Invalid |
| QID names no queue of the function | Invalid Queue Identifier or internal error |
| Completion queue QID does not exist | Internal error |
| The submission queue exists | Internal error |
| The queue controller refuses the queue | Internal error |

The new queue's completions go to completion queue QID, so CQID must be
QID. Fetching starts at once.

## Delete I/O Submission Queue (0x00)

| Field | Bits | Meaning |
|---|---|---|
| CDW10 | 15:0 | QID |

| Check | Status |
|---|---|
| QID is 0 | Invalid Queue Identifier |
| QID names no queue of the function | Invalid Queue Identifier or internal error |
| The submission queue does not exist | Internal error |
| The commands fetched from the queue do not complete within 2.5 s | Internal error |

The admin core stops fetching from the queue and waits up to 2.5 s for the
commands already fetched to complete, then deletes the queue. If they do not
complete in time, the queue stays, stopped, and the command fails: the HSM
could still complete them into a queue created in its place. The host
retries the deletion later, or disables the controller, which has the HSM
disable the partition before the queues are deleted.

## Delete I/O Completion Queue (0x04)

| Field | Bits | Meaning |
|---|---|---|
| CDW10 | 15:0 | QID |

| Check | Status |
|---|---|
| QID is 0 | Invalid Queue Identifier |
| QID names no queue of the function | Invalid Queue Identifier or internal error |
| Submission queue QID exists | Invalid Queue Deletion |
| The completion queue does not exist | Internal error |

## Identify (0x06)

| Field | Meaning |
|---|---|
| PRP1 | Buffer for the 102-byte data structure (physically contiguous) |

CNS is not checked: every Identify returns the data structure below. A
failed copy to the host gives *Data Transfer Error*.

| Bytes | Field | Value |
|---|---|---|
| 0–1 | PCI vendor id | `0x1414` |
| 2–3 | PCI subsystem vendor id | `0x1414` |
| 4–35 | SoC identifier | ASCII, as written by the SP |
| 36–67 | Firmware package version | ASCII, as written by the SP |
| 68–71 | — | 0 |
| 72 | MDTS: maximum data transfer size (power of two of the minimum page size) | 13 |
| 73 | — | 0 |
| 74–75 | Controller id | 0 for the PF, *n* + 1 for VF *n* |
| 76 | — | 0 |
| 77 | HSM submission queue entry size (maximum and minimum, power of two) | `0x66`: 64 bytes |
| 78 | HSM completion queue entry size | `0x44`: 16 bytes |
| 79 | — | 0 |
| 80–81 | HSM queue maximum outstanding commands | 2 |
| 82 | Fast-path MDTS | 13 |
| 83 | Fast-path submission queue entry size | `0x77`: 128 bytes |
| 84 | Fast-path completion queue entry size | `0x66`: 64 bytes |
| 85 | — | 0 |
| 86–87 | Fast-path queue maximum outstanding commands | 4 |
| 88–95 | Firmware security version number | From the boot key table |
| 96–99 | Version | `0x0001_0400` (1.4.0) |
| 100 | Controller type | 1 (IO controller) |
| 101 | — | 0 |

## Get Features (0x0A) and Set Features (0x09)

| Field | Bits | Meaning |
|---|---|---|
| CDW10 | 7:0 | Feature identifier (FID) |

A function that owns no resources gets *Invalid Field in Command*. With *n*
resources:

| FID | Feature | DW0 |
|---|---|---|
| `0x07` | Number of queues: HSM submission and completion queues, 0-based | (*n* − 1) in bits 15:0 and in bits 31:16 |
| `0xC1` | Number of fast-path submission and completion queues, 0-based | (2*n* − 1) in bits 15:0 and in bits 31:16 |
| `0xC2` | Runtime firmware capabilities (Get only) | `0x1`: bit 0, AES-GCM unaligned-data workaround |

Any other FID, and Set Features of `0xC2`, gets *Invalid Command Opcode*.
Set Features changes nothing: the queue counts follow the resources, and
DW0 is the same as for Get Features.

## Native firmware update (0x02, 0x10, 0x11, 0xC0–0xC2)

The security processor (SP) updates the firmware; the admin core passes the
PF's firmware-update commands to it (IPC
[Firmware Update](ipc.md#firmware-update)) through a 4 KiB buffer they
share, and polls a Commit while the SP programs the image
([flow](flows.md#native-firmware-update)). The commands are those of the
host's native firmware-update tool.

| Opcode | Command | CDW10 | CDW11 | Data (PRP1) |
|---|---|---|---|---|
| `0x02` | Get Log Page: firmware slot information | `0x007F_0003` (LID 3, NUMDL `0x7F`) | 0 | 512 bytes to the host |
| `0x10` | Firmware Commit | 8 or 9: commit action 1 (activate at the next reset), slot 0 or 1 | 0 | None |
| `0x11` | Firmware Image Download | Number of dwords, 0-based, below 1024 | Offset in dwords, up to `0x3FFF_FFFF` | (CDW10 + 1) × 4 bytes from the host |
| `0xC0` | Firmware Prepare | Image size, not 0 | Data length, 4..=4096 | From the host: a flags dword (bit 0: an impactful update is allowed), then an optional authorization token |
| `0xC1` | Firmware Capabilities | 0 | 0 | 64 bytes to the host |
| `0xC2` | Firmware Status | 0 | 0 | 64 bytes to the host |

| Check | Status |
|---|---|
| The command is from a VF | Invalid Field in Command |
| CDW0 bits 15:8 (fused operation, PSDT), CDW1–CDW5, PRP2 or CDW12–CDW15 are not 0 | Invalid Field in Command |
| CDW10 or CDW11 is not as in the table above | Invalid Field in Command |
| A command without data has PRP1 set; a command with data has PRP1 0, not dword-aligned, or its data crosses a host page | Invalid Field in Command |
| The SP did not answer a firmware-update request in time and may still be using the buffer | Internal error |

Data from the host is copied into the buffer under the PF's lock; the
command then goes to the SP, which replies with its status and a detail
code. The command completes with that status, and DW0 is the detail code,
also when the status is an error. On success, data for the host is copied
from the buffer to PRP1 under the PF's lock. A copy that fails gives *Data
Transfer Error*. An SP that does not reply within 30 s (the wait for the
channel included), refuses the message, or replies with a status that is
not a 15-bit status gives *Internal error*.

The SP answers a Commit with `0xFFFF` while it programs the image; the
admin core then asks again every 250 ms until another status comes, which
completes the Commit (`0x010B` on success). If that takes more than 120 s,
the Commit gets *Internal error*. A disable or reset of the PF's
controller stops the polling: the Commit gets no completion. `0xFFFF` for
any other command is an internal error.

## Set Resource Count (0xC3)

PF only; from a VF it gets *Invalid Command Opcode*.

| Field | Meaning |
|---|---|
| CDW10 | Target controller id |
| CDW11 | Resource count, 0..=65 |
| CDW12–CDW15 | VM launch GUID (16 bytes, CDW12 first, little-endian), passed to the HSM |

| Check | Status |
|---|---|
| Count above 65 | Invalid Field in Command |
| Target controller id above 64 | Invalid Field in Command |
| Not enough free resources (see step 3) | Internal error |
| The HSM refuses the new resources, or does not reply within 25 s | Internal error |

Under the target's lock:

1. If the target is a VF, the admin core clears its `CC.EN`, even if the
   count does not change: the VF's VM is gone. If the VF's controller is
   ready, the admin core then disables it before any resource changes: its
   IO submission queues drain (up to 5 s), the HSM disables its partition,
   and its queues are deleted (all within 10 s). If the controller is not
   ready but the HSM may still have its partition enabled (see
   [Flows](flows.md#partitions-left-enabled)), the HSM is asked to disable
   it again.
2. If the count does not change, no resource moves, and DW0 is the count.
   The HSM gets Set Resource with the function's unchanged resource bitmap
   and the GUID only if the HSM did not confirm the function's last
   request, or if the count is not 0 and the GUID differs from the one the
   HSM last confirmed for the function (a new VM): the HSM keeps the
   partition and binds the new VM launch GUID. A replay of the same count
   and GUID, which the host sends whenever it re-initializes the
   controller, is not sent: the HSM keeps the GUID across disables and
   resets of the controller. The admin core forgets the confirmed GUIDs
   when it restarts and on PERST# or a PF FLR, so the next request is sent.
3. Otherwise a larger count takes the lowest-numbered free resources above
   the function's highest-numbered resource that has queues (any free
   resources if none has). A smaller one gives up the function's
   highest-numbered resources: the queues on them are deleted at once, but
   the resources stay the function's until the HSM confirms that the
   partition dropped them (when the HSM fails to free resources, the
   partition keeps them, and the keys in them). Either way, the queue ids
   that stay valid keep naming the same queues. The resource table is
   persisted, and the HSM gets Set Resource with the bitmap of the
   resources the function keeps and the GUID. DW0 is 0.

If the HSM refuses or does not reply, a larger count stays assigned, and a
smaller one does not take effect: the function keeps its count and all its
resources, though the queues on the resources it was to give up are gone.
Either way the function's next Set Resource Count is sent to the HSM, even
with the same count and GUID.

## Get Resource Count (0xC4)

| Field | Meaning |
|---|---|
| CDW10 | Target controller id |

DW0 is the target's resource count. Any function may ask about any
function. A target controller id above 64 gets *Invalid Field in Command*.

## VF live migration (0xC5–0xC9)

PF only; from a VF they get *Invalid Field in Command*. The target is a VF.

| Field | Meaning |
|---|---|
| CDW10 | Target controller id |
| PRP1 | VF Save and VF Restore: the 8720-byte [image](#live-migration-image) buffer (physically contiguous) |

| Check | Status |
|---|---|
| Target controller id above 64 | Invalid Field in Command |
| The target is the PF | Internal error |

| Opcode | Command | Action |
|---|---|---|
| `0xC5` | VF Prepare | None |
| `0xC6` | VF Stop | Stops fetching from the VF's IO submission queues and waits up to 2.5 s for the commands already fetched to complete |
| `0xC7` | VF Start | Starts fetching from the VF's IO submission queues and enables the VF's MSI-X messages |
| `0xC8` | VF Save | Builds the image and copies it to PRP1, then clears the VF's `CC.EN` and, if its controller is ready, disables it (as Set Resource Count does) |
| `0xC9` | VF Restore | Copies the image from PRP1, checks it, and recreates the VF's controller and queue state |

VF Save and VF Restore give *Data Transfer Error* when the copy fails. A
failed VF Save leaves the VF as it was. VF Restore also checks:

| Check | Status |
|---|---|
| The image CRC is wrong | Internal error |
| The image's resource count differs from the VF's | Internal error |
| The image holds more than 195 IO submission or completion queues | Internal error |
| An IO queue of the image has size 0 or above 1023 or a base address that is not dword aligned, or a submission queue's completion queue id is not its own id | Internal error |
| A queue id of the image names no queue of the VF | Invalid Queue Identifier or internal error |
| An IO queue of the image exists already or appears twice, or a submission queue's completion queue is not in the image | Internal error |
| The HSM refuses to enable the VF, or does not reply within 10 s | Internal error |
| The queue controller refuses a queue | Internal error |

The image is checked in full before anything changes. If the queue
controller then refuses a queue, the restore is undone: the queues created
are deleted, and the HSM is told to disable the VF (the restored controller
registers stay). If the HSM does not confirm that disable, or does not
answer the enable, the partition counts as
[left enabled](flows.md#partitions-left-enabled). The destination VF must
first get the same resource count with Set Resource Count. Restore leaves
the VF's controller enabled and ready, with its admin queues running and
its IO submission queues stopped until VF Start. See
[Flows](flows.md#vf-live-migration).

## Live-migration image

8720 bytes, little-endian. The VF's partition state stays with the HSM, so
the partition fields of the format are written as zero.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | Version: `0x0001_0001` (1.1) |
| 4 | 4 | Resource count |
| 8 | 2 | IO submission queue count |
| 10 | 2 | IO completion queue count |
| 12 | 40 | Controller registers (below) |
| 52 | 20 | Admin completion queue entry |
| 72 | 20 | Admin submission queue entry |
| 92 | 195 × 20 | IO completion queue entries |
| 3992 | 195 × 20 | IO submission queue entries |
| 7892 | 824 | Partition state fields (session mask, FIPS status, masked keys): zero |
| 8716 | 4 | CRC-32 (ISO-HDLC) of the image, with this field taken as zero |

Controller registers, ten words in this order: `VS`, the interrupt mask
(`INTMS`/`INTMC`), `CC`, `AQA`, `ASQ` low and high, `ACQ` low and high,
`CMBLOC`, `CMBSZ`. Restore writes them back except `CC`; the admin core
sets `CC.EN` itself. Images from earlier admin firmware hold 0 in place of
`CC`.

Submission queue entry:

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | Host queue id |
| 2 | 2 | Size (entries, 0-based) |
| 4 | 2 | Completion queue id |
| 6 | 2 | — |
| 8 | 8 | Base address (low word first) |
| 16 | 2 | Head |
| 18 | 2 | Tail |

Completion queue entry:

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | Host queue id |
| 2 | 2 | Size (entries, 0-based) |
| 4 | 8 | Base address (low word first) |
| 12 | 2 | Attributes: bit 0 interrupts enabled, bit 1 phase tag |
| 14 | 2 | Interrupt vector as programmed (a fast-path queue's host vector minus 16) |
| 16 | 2 | Head |
| 18 | 2 | Tail |

The admin queue entries have queue id 0.
