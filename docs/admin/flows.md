<!--
Copyright (c) Microsoft Corporation.
Licensed under the MIT License.
-->

# Admin Core Flows

How the admin core handles each kind of event: its steps in order and the
time limits that apply. Functions, resources and device queues are described
in the [overview](README.md), the admin commands in
[Admin commands](commands.md) and the messages in
[Inter-core messages](ipc.md). Each section names the core module that
implements the flow, under `fw/admin/core/src`.

Messages to the HSM go one at a time
([channels](ipc.md#requests-the-admin-core-sends)); each time limit on an
HSM reply below starts once the message has the channel, unless it is said
to include the wait for the channel. The PCIe reset event does not use the
channel.

## Controller enable, disable and subsystem reset

`ctrl.rs` (`run_ctrl`).

The queue controller reports the functions whose `CC.EN` the host wrote,
and the functions that received an NVM subsystem reset (NSSR). Set Resource
Count of a VF and VF Save clear the VF's `CC.EN` themselves, and run the
disable steps below on the spot, under the VF's lock, if the VF is ready.
Changes are handled one function at a time, lowest wire index first (so the
PF last); pending subsystem resets come after pending enable and disable
changes.

Each change runs under the function's lock and compares `CC.EN` with
`CSTS.RDY`:

| `CC.EN` | `CSTS.RDY` | Action |
|---|---|---|
| 1 | 0 | Enable |
| 0 | 1 | Disable |
| 0 | 0 | Send the HSM what it missed for the partition, if anything (see [Partitions left enabled](#partitions-left-enabled)) |
| 1 | 1 | None |

An NSSR runs the disable steps whatever the controller state.

The host waits 10.5 s for `CSTS.RDY` to change, so an enable or a disable
ends within 10 s of its start: the waits for the HSM channel and, for a
disable, for the queues to drain count against it.

### Enable

1. If the HSM missed a reset of the partition (see
   [Partitions left enabled](#partitions-left-enabled)), send it first:
   PFN Enable/Disable (*migrate*) for a subsystem reset whose *migrate*
   the HSM did not confirm, then (*disable*) for a partition left enabled.
   Unless the HSM confirms them, stop: the controller stays not ready (the
   HSM's *enable* accepts an enabled partition).
2. Send PFN Enable/Disable (*enable*) to the HSM and wait for its reply,
   within the 10 s.
3. If the HSM refuses (any non-zero status; for example a VF that has no
   resources yet) or does not reply: log a warning and stop. A partition
   the HSM did not answer for counts as left enabled. The controller stays
   not ready, and the host times out; to retry, it clears and sets `CC.EN`
   again.
4. If the host cleared `CC.EN` meanwhile (it is tearing its admin queues
   down), send PFN Enable/Disable (*disable*) to the HSM to undo the
   enable, for the rest of the 10 s; unless the HSM confirms in time, the
   partition counts as left enabled. The controller stays not ready.
5. Create the admin completion queue (interrupt vector 0) and submission
   queue from `ACQ`, `ASQ` and `AQA`. On failure: log an error, and undo
   the enable as in step 4. The controller stays not ready.
6. Set `CSTS.RDY` (which clears `CSTS.CFS`), mark the function's admin
   queues valid (a new epoch) and enable the function's MSI-X messages.

### Disable and subsystem reset

1. Stop fetching from the function's IO submission queues and wait up to
   1.25 s (as the reference firmware) for the commands already fetched to
   complete. The HSM changes a partition without a lock, on the promise
   that none of its host IO is in flight: if the commands do not complete
   in time, the admin core stops (an explicit failure, with a crash dump),
   and the SP resets the device.
2. Send PFN Enable/Disable to the HSM — *disable*, or *migrate* for an
   NSSR — and wait for its reply for the rest of the 10 s. A refusal or no
   reply is logged: the partition counts as left enabled, or the *migrate*
   stays due. The steps go on.
3. Tear the function down: delete its IO submission and completion queues
   and its admin queues, clear `CSTS.RDY`, forget the queues (the function
   keeps its resources), invalidate its commands in flight (a new epoch),
   and persist the resource table.

### Partitions left enabled

The HSM may keep a function's partition enabled although its controller is
not ready: it did not confirm a *disable*, or did not answer an *enable*.
The admin core then sends PFN Enable/Disable (*disable*) again at the
function's next controller change (before an enable, or when `CC.EN` is
cleared), VF FLR or, for a VF, Set Resource Count or VF Restore, until the
HSM confirms. Likewise, after a subsystem reset whose *migrate* the HSM did
not confirm, the admin core sends *migrate* again, first (before an enable
or a VF Restore, or when `CC.EN` is cleared), so that the partition does
not keep its state from before the reset. Until the HSM confirms them, the
controller is not enabled; until it confirms the *disable*, a VF's
resources do not change hands. The HSM's *disable* of a partition that is
not enabled succeeds, so the retry of a disable whose reply was lost
succeeds. Once the controller is ready again, and after PERST# or a PF FLR
(the HSM releases every partition), nothing is due.

A *migrate* the HSM confirmed leaves the partition enabled as well, with
the VM's migrated state, for the controller's next enable. So a VF's Set
Resource Count has the HSM disable the partition of a VF that is not ready
before the VF changes hands; only a repeat of the count and GUID the HSM
confirmed (the same VM) keeps it.

While a firmware update holds them masked, controller events wait: masking
clears only the queue controller's event interrupt enable, and the event
status is cleared only when the admin core takes the events.

## Admin command processing

`cmd/mod.rs` (`run_cmd_dispatch`, `run_cmd_worker`), and the admin channel
in `fw/admin/plat/uno/pal/src/io.rs`.

1. The queue controller fetches commands from the admin submission queues
   of all functions on IO channel 2 and delivers them into the admin
   channel's ring (128 entries) and command buffers. An admin submission
   queue has one credit, so a function's next command is fetched only after
   the credit returns.
2. The dispatcher takes each delivered entry:
   - an entry in an unknown buffer is logged and ignored;
   - an entry fetched from an admin submission queue that was deleted
     since is dropped: its buffer is freed, and no credit returns (the
     queue it came from is gone, and the queue created in its place
     starts with a full credit). Before an admin submission queue is
     deleted or created, the entries delivered so far are taken off the
     ring and marked with the queue's generation then;
   - any other entry with a fetch error, from an unknown function, or
     from a queue other than the function's admin queue is logged and
     dropped: its buffer is freed and its queue's credit returned;
   - a command of a function whose controller is not ready is released
     without a completion;
   - any other command is queued (8 deep) for the workers, with the
     function's epoch.
3. A worker executes the command, unless the function's epoch changed
   meanwhile (its controller was disabled or reset): then the command is
   dropped, with no completion. A command that waits for a function's lock
   checks the epoch again once it holds it, and is dropped the same way if
   it changed.
4. If the function's epoch has not changed, the worker posts the
   completion under the function's lock, which every teardown of the
   function takes, so that its admin queues stay while the hardware may
   still write the completion. It takes a completion buffer (waiting up to
   1 s for one), writes the completion entry into it and hands it to the
   queue controller, which writes it to the function's admin completion
   queue (filling in the submission queue head and identifier and the phase
   tag) and reports back. The worker waits up to 1 s for the report,
   re-polling the report ring in case an interrupt was lost; a completion
   the queue controller does not report in that time stops the admin core
   (an explicit failure, with a crash dump), as a copy the GDMA does not
   finish does. A failure the queue controller reports is logged.
5. The worker releases the command, still under the lock: the command
   buffer goes back to the free list, and the credit returns to the
   function's admin submission queue, unless that queue was deleted or
   recreated since the command was fetched.

## PCIe resets

`pcie.rs` (`run_pcie`, `run_vflr`).

PCIe events reported together are handled in this order: the TDISP error
and insecure IDE stream notifications are queued first (the resets may
wait long for the HSM, and the SP gets the notifications highest priority
first), then PERST# asserted, PERST# deasserted, PF FLR, VF FLRs. Each
also queues a [TDISP notification](#tdisp-notifications).

### PERST# asserted

1. The DOE mailbox goes to standby, dropping any exchange in progress. A
   *PERST# asserted* notification is queued.
2. If the link was up (also at the first assertion after a warm or
   firmware-update reset that found the link not up: the link may then
   still have been training from the previous image's bring-up):
   1. Take every function's lock, which waits for the commands and flows
      in progress (a Set Resource Count, for example, holds its target's
      lock while it waits for the HSM), so that none reaches the HSM after
      the reset.
   2. Send the PCIe reset event (*PERST#*) to the HSM, and wait for its
      acknowledgement (the HSM releases every partition), however long it
      takes: a warning is logged every 10 s without it. Nothing is freed
      before it; if the HSM hangs, the SP's crash monitor resets the
      device.
   3. For every function, delete its IO and admin queues and reset its
      controller register set (which republishes its capabilities). Free
      every resource, forget every queue, give every function a new epoch,
      persist the resource table, and release the locks.
   4. Reset the PCIe controller, unless PERST# is deasserted again by then.

### PERST# deasserted

1. If the link was down: check that PERST# stays deasserted, reset the
   PCIe controller, wait for the PHY clock, configure the MAC (which also
   ends any configuration request retry left by an FLR that PERST#
   superseded), enable the DOE mailbox and start link training. If PERST#
   does not stay deasserted, nothing is done; if the PHY clock does not
   run, the MAC is not configured. Either is logged.
2. If the link is up (configured now or before), the DOE mailbox leaves
   standby. In any case, a *PERST# deasserted* notification is queued.

### PF FLR

1. The DOE mailbox drops any exchange in progress, resetting the mailbox.
   An *FLR* notification is queued.
2. If the link is up (the link state is read again if the link was down:
   it may have come up without a PERST# deassertion the admin core saw):
   reset every function as for PERST# (steps 2.1 to 2.3 above), with the
   PCIe reset event *FLR*. Then complete the FLR: signal its end to the
   PCIe controller, wait up to 100 ms for the controller to finish it, and
   clear its state. The controller retries configuration requests to the
   function until then. A timeout is logged. If the link is down, PERST#
   superseded the FLR, and the next link bring-up ends the retries.

### VF FLRs

1. The VFs join the set of pending VF FLRs. An *FLR* notification is
   queued.
2. `run_vflr` handles the pending VFs lowest first, each under its lock. If
   the VF's controller is ready, or its partition was
   [left enabled](#partitions-left-enabled): stop fetching from the VF's
   IO submission queues and wait for the commands already fetched, as for
   a disable (up to 1.25 s, or the admin core stops), then send PFN
   Enable/Disable (*disable*) to the HSM (up to 10 s; a refusal or no reply
   is logged, and leaves the partition counted as left enabled) and tear
   the VF down as for a disable (it keeps its resources). Then complete the
   FLR as for the PF.

### TDISP error and IDE

A TDISP error interrupt (functions whose TDISP state moved to ERROR, and
the captured registers) and an insecure IDE stream only queue a
notification, before the resets reported with them are handled.

The IDE interrupt also reports the host swapping receive key sets (a
K-bit toggle). The admin core acknowledges the interrupt causes, then the
per-stream toggles it saw, and copies the current receive K-bits of each
toggled stream (link stream 0, selective stream 0) to its transmit side.
A toggle after either acknowledgement raises the interrupt again.

## Impactless firmware update

`sp.rs` (`run_sp_requests`).

Before it updates the firmware with a warm reset, the SP sends Shutdown
with a drain budget. The admin core:

1. Takes the budget: the SP's value if it is between 500 ms and 25 s,
   otherwise 1.5 s.
2. Quiesces: stops fetching from every host submission queue (control and
   fast path), masks controller events, holds the DOE mailbox, and holds
   back the TDISP notifications not yet sent.
3. Waits, checking every 2 ms, until no admin command is in progress, no
   RNG self-test quiesce is active, no DOE exchange or TDISP notification
   is in progress, the SP is not using the DOE buffer for a request it did
   not answer in time (the next image would not know), no controller
   change, PCIe reset (PERST#, PF FLR) or VF FLR is pending or in progress,
   both inbound engines (control and fast path) report that they stopped
   fetching, and every submission queue has its credits back (the admin
   queues of ready controllers and every IO queue). If the budget runs out
   first, the status is *timeout*.
4. If less than 500 ms of the budget is left, the status is *timeout*.
   Otherwise it sends Shutdown to the HSM with the remaining budget as the
   HSM's drain time, and waits that long for the reply, the wait for the
   HSM channel included: *success* if the HSM agrees, *failed* otherwise.
   A *success* becomes *failed* if a PCIe reset or VF FLR was reported
   since the wait ended: the update's reset would cut its handling short.
5. Replies to the SP with the status.
6. On success, waits for the SP's reset: for the rest of the budget, at
   least 1 s. If none comes (the SP's reset failed, or the SP stopped
   waiting for the reply), it logs an error and resumes.
7. Resumes (after a failure, or when no reset came): restarts fetching,
   unmasks controller events and releases the DOE mailbox (which stays busy
   while the SP may still be using the DOE buffer, see
   [DOE mailbox](#doe-mailbox)).

While the mailbox is held, the mailbox task reports it busy whenever it is
idle (and up, the link configured), so the host does not start an exchange;
a request the host starts anyway gets an error. An exchange already in
progress runs to its end, and the drain waits for it.

After the reset, the new image starts with the firmware-update reset type:
controller registers, host queues, the admin channel and the resource table
are kept, and after the start-up handshake the admin core restarts fetching
and unmasks controller events ([Start-up](README.md#start-up)), so the
host's queues survive the update.

## Stop interface

`sp.rs` (`run_stop_interface`).

The SP sends Stop Interface with a set of functions (a VF bitmap and the PF)
when it stops their TDISP interfaces. The admin core first stops fetching
from the IO submission queues of every listed function. Then it stops the
listed functions one at a time, lowest wire index first, spending at most
1.1 s on each, the wait for its lock included (the SP allows 1.2 s per
function). For each function, the admin core:

1. takes the function's lock; if that does not happen in time, the
   function has failed, and the admin core goes on with the next one;
2. stops fetching from the function's IO submission queues again (a queue
   created meanwhile included) and waits for the commands already fetched,
   for the time left minus 400 ms; on a timeout the function has failed,
   and the HSM is not asked to disable its partition (it must not, with
   host IO in flight);
3. sends PFN Enable/Disable (*disable*) to the HSM and waits for the rest
   of the 1.1 s, the wait for the HSM channel included; a refusal or no
   reply is logged, and the function has failed.

Then it replies *success*, or *failed* if any function failed. The
controllers stay ready and keep their queues and resources; their IO
submission queues stay stopped until they are recreated (or, for a VF,
until VF Start). A malformed request (also one with the response flag set)
gets *invalid field*.

## RNG self-test quiesce

`hsm.rs` (`run_hsm_requests`).

The HSM core runs a periodic self-test a minute. Its random-number
generator test (the DRBG known-answer test, the last of its cycle) is
state-destructive, so it runs only while no host command to the HSM is in
progress. The HSM asks the admin core to quiesce host IO first:

1. **Prepare.** If a firmware update or another quiesce is in progress, the
   admin core replies *deferred*. Otherwise it stops fetching from the
   control path (the admin and HSM submission queues), and waits, checking
   every 2 ms for up to 1.5 s, until fetching has stopped and every HSM
   submission queue has its credit back. Then it replies *success*;
   otherwise it restarts fetching and replies *deferred*.
2. **Done.** The admin core restarts fetching and replies *success*.

The HSM stops without sending Done when its test fails. If no Done comes
within 1 s of the *success* (as in the reference firmware), the admin core
leaves fetching stopped and enters the FIPS error state: it raises the
Mailbox0 error interrupt to the SP and halts (see
[Faults](README.md#faults)). A Done that comes later does the same, as in
the reference firmware, and other HSM requests do not put the expiry off. A
Done with no quiesce active gets *invalid field*.

The HSM retries a deferred test every 6 s, up to 9 times, then treats the
test as failed. It allows 30 s for each reply. With one test a minute, the
quiesce comes roughly every 70 minutes.

## DOE mailbox

`doe.rs` (`run_doe`); the mailbox driver in
`fw/admin/plat/uno/drivers/doe`.

The host writes a request into the DOE mailbox and sets Go. The admin core
moves the request into the DOE buffer in shared SRAM, the SP processes it in
place, and the admin core streams the response from the buffer back to the
host.

| State | Meaning |
|---|---|
| Standby | From PERST# assertion (or a start-up without a link) to the next PERST# deassertion: mailbox events are ignored. After a warm or firmware-update reset, a link still training from the bring-up before comes up without a PERST# deassertion: the admin core checks it every 100 ms, and serves the mailbox once it is up |
| Idle | No exchange |
| Receiving | Request data is arriving |
| Sending | The host is reading the response |
| Error | An error was reported; only an abort, a PF FLR or PERST# clears it |

Events, highest priority first when several are pending:

| Event | In state | Action | Next state |
|---|---|---|---|
| Abort | Any but Standby | Drop the exchange (resetting the mailbox if one was in progress) and the other pending events; report idle | Idle |
| Poisoned write, TX overflow, RX underflow | Any but Standby | Report an error | Error |
| TX done | Sending | Clear the buffer; report idle | Idle |
| TX ready | Sending | Send the next part of the response | Sending |
| Go | Idle, Receiving | Move the rest of the request into the buffer, check that it is complete (its length is in the DOE header), report busy, and ask the SP to process it (up to 5 s, the wait for the SP channel included). If an abort, an FLR or PERST# came meanwhile, drop the response and handle that event next. On success, fill the transmit FIFO (512 words at a time, the last word flagged) and report ready. On failure, report an error | Sending or Error |
| RX ready | Idle, Receiving | Move the received words into the buffer | Receiving |

A request longer than the buffer (4 KB) is an error, and so is a new
request (RX ready or Go in Idle) while a firmware update holds the mailbox.
PERST# assertion puts the mailbox in standby (dropping any exchange);
PERST# deassertion returns it to idle once the link is up (the link
bring-up re-enables the mailbox hardware), and leaves it in standby if the
bring-up failed; a PF FLR drops any exchange and resets the mailbox. Both
also drop the events still pending, as an abort does: they belong to the
dropped exchange. *Report idle* means reporting Busy instead while a
firmware update holds the mailbox or the SP may still be using the buffer;
the mailbox task reports a change of the hold itself, while the mailbox is
idle.

If the SP does not answer within 5 s, the exchange ends with an error, but
the SP may still be working in the buffer. Until its late answer comes
(checked every 100 ms), the mailbox reports Busy when idle, a new request
(RX ready or Go) is an error, and an abort, an FLR or PERST# leaves the
buffer as it is. The buffer is cleared when the answer comes.

## TDISP notifications

`tdisp.rs` (`run_tdisp`).

Security-relevant PCIe events go to the SP's TDISP policy engine. Each
source has at most one pending notification; a new event of a pending
source merges into it (a TDISP error adds its functions and replaces the
registers; an IDE event replaces the status). Notifications go out one at a
time, highest priority first:

| Priority | Source | Content |
|---|---|---|
| 0 | TDISP error | Functions whose TDISP state moved to ERROR; interrupt status and the captured configuration request |
| 1 | IDE stream insecure | IDE interrupt status |
| 2 | FLR (PF or VF) | — |
| 3 | PERST# deasserted | — |
| 4 | PERST# asserted | — |

The SP has 30 s to reply, plus 1.2 s per function of a TDISP error (it
first stops their interfaces, allowing 1.2 s per function); a failure or
timeout is logged. A firmware update holds back the notifications not yet
sent.

## VF live migration

`lm.rs`; the commands are in
[Admin commands](commands.md#vf-live-migration-0xc50xc9).

The PF moves a VF's controller and queue state from one device to another.
The VF's partition state stays with the HSM.

On the source device:

1. **VF Prepare**: no action.
2. **VF Stop**: stop fetching from the VF's IO submission queues, and wait
   up to 1.25 s for them to drain; if they do not, the command fails, and
   the queues stay stopped.
3. **VF Save**: build the [live-migration image](commands.md#live-migration-image)
   (resource count, controller registers, admin and IO queue state) and
   copy it to the PF's buffer. If the copy fails, the VF is left as it was,
   for a retry. Otherwise clear the VF's `CC.EN` and, if the VF is ready,
   disable it as for a host disable (draining, the HSM's *disable*,
   teardown) before the command completes.

On the destination device:

1. **Set Resource Count**: give the VF the same number of resources.
2. **VF Restore**: read and check the image (CRC, resource count, queue
   counts, the admin queue entries and every IO queue entry), send PFN
   Enable/Disable (*enable*) to the HSM (up to 10 s), restore the
   controller registers and the admin queues, recreate the IO completion
   and submission queues (the submission queues stopped), persist the
   resource table, start fetching from the admin submission queue, set
   `CC.EN` and `CSTS.RDY`, and enable MSI-X. If
   the queue controller refuses a queue, the restore is undone: the queues
   created are deleted, and the HSM gets PFN Enable/Disable (*disable*).
   If the HSM does not answer the enable, or does not confirm the undo,
   the partition counts as [left enabled](#partitions-left-enabled).
3. **VF Start**: start fetching from the VF's IO submission queues, and
   enable MSI-X.
