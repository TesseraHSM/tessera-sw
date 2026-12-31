<!--
Copyright (c) Microsoft Corporation.
Licensed under the MIT License.
-->

# Admin Core Firmware

The admin core is the device's controller-management core. It runs the
firmware in [`fw/admin`](../../fw/admin) and:

- serves the admin queues of the physical function (PF) and its 64 virtual
  functions (VFs): queue creation and deletion, resource assignment,
  Identify, features and VF live migration;
- follows controller enable and disable (`CC.EN`) and NVM subsystem resets,
  and tells the HSM core about them;
- handles PCIe resets: PERST#, the PF function-level reset (FLR) and VF
  FLRs;
- serves the security processor (SP): the start-up handshake, the shutdown
  that precedes an impactless firmware update, and stop-interface requests;
  and forwards DOE requests and TDISP events to it;
- quiesces host IO for the HSM core's periodic random-number-generator
  self-test.

It does not process host IO. The HSM core and the fast-path cores fetch and
complete IO commands from the queues the admin core creates.

| Document | Contents |
|---|---|
| This page | Source layout, execution model, start-up, functions and resources, memory, faults, logging, building and testing |
| [Flows](flows.md) | Controller enable and disable, admin command processing, PCIe resets, firmware update, stop interface, RNG self-test quiesce, DOE, TDISP notifications, VF live migration |
| [Admin commands](commands.md) | The admin command set: fields, results, status codes, the Identify data and the live-migration image |
| [Inter-core messages](ipc.md) | Messages exchanged with the SP and the HSM core: format, channels, status codes and timeouts |

## Source layout

The admin firmware follows the layering of the HSM firmware: a
platform-independent core, a platform abstraction layer (PAL) contract, and
a platform implementation.

| Path | Crate | Contents | HSM counterpart |
|---|---|---|---|
| `fw/admin/core` | `tsra_fw_admin_core` | All admin logic, as async services of `Admin<P: AdminPal>`. `no_std`, with no executor or hardware dependency. | `fw/core` |
| `fw/admin/pal/traits` | `tsra_fw_admin_pal_traits` | The PAL contract (`AdminPal` and its sub-traits) and the decoded types the core works with. | `fw/pal/traits` |
| `fw/admin/plat/uno` | — | The Uno platform: a cargo workspace of its own, built for `thumbv7em-none-eabi`. | `fw/plat/uno/fw` |
| `fw/admin/plat/uno/app` | `tsra_fw_uno_admin_app` | Entry point, Embassy tasks and the run loop. | `fw/plat/uno/fw/app` |
| `fw/admin/plat/uno/pal` | `tsra_fw_uno_admin_pal` | `UnoAdminPal`: the PAL on the Uno SoC. | `fw/plat/uno/fw/pal` |
| `fw/admin/plat/uno/drivers/*` | `tsra_fw_uno_admin_drivers_*` | Register-level drivers (below). | `fw/plat/uno/fw/drivers` |
| `fw/admin/plat/uno/crates/fault` | `tsra_fw_uno_admin_fault` | Panic, exception and error-interrupt handlers. | `fw/plat/uno/fw/crates/fault` |
| `fw/admin/plat/uno/pac` | `tsra_fw_uno_admin_pac` | The admin core's interrupt numbers and vector table. | `fw/plat/uno/fw/drivers/pac` |

The core and the PAL traits are members of the root workspace, so they build
and test on the host. There is no std (simulator) platform for the admin
core; its scenario tests run it against a fake platform instead (see
[Testing](#testing)).

The Uno platform reuses crates of the HSM firmware's tree: the generated
register definitions (`tsra_fw_uno_reg_soc`, from
`fw/plat/uno/rdl/soc/*.rdl`, and `tsra_fw_uno_reg_cortex_m`), the SoC reset
type (`tsra_fw_uno_drivers_soc`), the TCON wakeup timers
(`tsra_fw_uno_drivers_tcon`), the SysTick time driver
(`tsra_fw_uno_drivers_systick`) and the crash-dump format
(`tsra_fw_uno_crashdump`).

| Driver | Hardware |
|---|---|
| `ucd` | Queue controller: every function's controller registers, controller events, submission and completion queues, the IO controllers' engines, and the admin channel (channel 2 of IO controller 0) |
| `gdma` | GDMA channel 0, used to copy to and from host memory |
| `pcie` | PCIe endpoint controller: PHY and MAC set-up, PERST#, FLRs, TDISP error capture, link status |
| `doe` | PCIe data object exchange mailbox |
| `ide` | PCIe integrity and data encryption interrupt servicing |
| `msix` | MSI-X message generation |
| `ipc` | Doorbell IPC: message rings in shared SRAM and doorbell descriptors |
| `nvic` | NVIC pending, enable and clear |
| `sys` | Block resets, the liveliness word, the FIPS error mailbox, SP-provided identity, the persistent resource table, the stack guard |
| `ecc` | ECC error reporting of the TCMs and the shared SRAM |
| `log` | Text log on the UART |

## Execution model

The admin core is a single Cortex-M7 core. It runs one Embassy executor in
thread mode; there is no heap and all state is static. `main`:

1. creates the `Admin` instance around `UnoAdminPal`;
2. brings up the hardware (`AdminPal::init`, see [Start-up](#start-up));
3. rebuilds function state (`Admin::start`);
4. spawns the heartbeat task and the boot task, which runs the start-up
   handshake and then spawns every other service;
5. runs this loop forever:

```text
loop {
    executor.poll();      // run the tasks that were woken
    pal.poll_once();      // send queued log bytes; service event interrupts
}
```

The loop never sleeps.

### Interrupts

Event interrupts are never enabled in the NVIC. `UnoAdminPal::poll_once`
reads NVIC pending words 2 to 5, and for each pending event interrupt clears
it, acknowledges the source and wakes the task waiting for it:

| IRQ | Source | Effect |
|---|---|---|
| 165 | PERST# asserted | PCIe event `perst_down` |
| 166 | PERST# deasserted | PCIe event `perst_up` |
| 167 | PCIe controller | PCIe events: PF FLR, VF FLRs, TDISP error |
| 96 | Queue controller | Controller events: `CC.EN` changes, NVM subsystem resets |
| 128 | IPC doorbells (interrupt block 0) | Wakes the channel the doorbell belongs to |
| 109 | Admin channel completions posted | Completes admin completion posts |
| 65 | GDMA channel 0 completion | Completes host copies |
| 102 | Admin channel commands delivered | Wakes the command receiver |
| 172 | DOE mailbox | DOE events |
| 168 | IDE | PCIe event `ide_insecure` |

The IPC channels and the admin command receiver also re-poll their rings
every 100 ms, so a lost doorbell or interrupt only delays a message.

Error interrupts are vectored and handled in `crates/fault`
(see [Faults](#faults)):

| IRQ | Source |
|---|---|
| 89 | TCON wakeup timer 1: another core crashed |
| 92, 93 | Double-bit ECC error in the shared ITCM or in the HSM core's DTCM |
| 75 | Double-bit ECC error in the shared SRAM |
| 64 | GDMA error |
| 97 | Queue controller common block: parity error |
| 99, 106 | Inbound or outbound queue engine error |

### Tasks

Every service is an async method of `Admin` that runs forever; each runs as
its own Embassy task.

| Method | Tasks | Role |
|---|---|---|
| `run_heartbeat` | 1 | Refreshes the liveliness word every 250 ms |
| `run_cmd_dispatch` | 1 | Receives admin commands and queues them (8 deep) for the workers |
| `run_cmd_worker` | 4 | Executes admin commands and posts their completions |
| `run_ctrl` | 1 | Controller enable, disable and NVM subsystem resets |
| `run_pcie` | 1 | PERST#, PF FLR, TDISP and IDE events |
| `run_vflr` | 1 | VF FLRs |
| `run_sp_requests` | 1 | SP shutdown requests (firmware update) |
| `run_stop_interface` | 1 | SP stop-interface requests |
| `run_hsm_requests` | 1 | HSM requests (RNG self-test quiesce, test crash, negative self-test) |
| `run_doe` | 1 | DOE mailbox |
| `run_tdisp` | 1 | TDISP notifications to the SP |
| `run_telemetry` | 1 | Logs PCIe link changes (checked every second) |

### Concurrency rules

- State uses single-threaded interior mutability (`Cell`, `RefCell`). No
  borrow is held across an `.await`.
- Every function has an async lock. Everything that changes a function's
  state takes it: admin commands that act on the function, controller
  events, FLRs, stop-interface and live migration. A copy to or from a
  function's host memory holds its lock too (VF Save and VF Restore take
  the PF's for their copy), so no copy outlives the function's disable or
  reset, and so does the posting of a command's completion. PERST# and the
  PF FLR take every function's lock, before they tell the HSM.
- A function has at most one admin command in flight: its admin submission
  queue has one credit, which returns when the command is released after
  its completion is posted. Commands of different functions run
  concurrently on the four workers. Messages to the HSM go one at a time,
  though: while Set Resource Count waits for the HSM (up to 25 s), every
  other flow that sends the HSM a message waits too, until its own time
  limit if that includes the wait for the channel (a controller change
  ends within 10 s, see [Flows](flows.md#controller-enable-disable-and-subsystem-reset)).
- A function's epoch changes whenever its admin queues are created or
  deleted. A command fetched before the change gets no completion, and
  does not act unless it already holds its target's lock.

## Start-up

### Hardware bring-up

`AdminPal::init` reads the reset type from the SoC and brings up the
hardware the admin core owns. A firmware-update reset keeps the host
interface running, so it skips the steps that would disturb it.

| Step | Power-on | Warm | Firmware update |
|---|---|---|---|
| Stack guard, SysTick, liveliness word | ✓ | ✓ | ✓ |
| Validation builds: the SP's negative self-test request taken, the HSM's selection written ([words](ipc.md#shared-status-words)) | ✓ | ✓ | ✓ |
| SP debug-log ring reset to empty | ✓ | ✓ | ✓ |
| Crash-notification interrupt (wakeup timer 1) enabled; GDMA stopped; ECC and error interrupts enabled | ✓ | ✓ | ✓ |
| Bulk-crypto key vault zeroized | ✓ | ✓ | — |
| GDMA block reset | ✓ | ✓ | ✓ |
| IO controllers (both queue groups) reset and initialized | ✓ | ✓ | — |
| IPC: stale doorbells cleared, SP channels set up | ✓ | ✓ | ✓ |
| Controller capabilities published | Full (also clears `CSTS.RDY`) | Firmware capability word only | Firmware capability word only |
| GDMA and its channel 0 enabled | ✓ | ✓ | ✓ |
| MSI-X state machine enabled | ✓ | — | — |
| Controller-event interrupts enabled | ✓ | ✓ | — |
| Admin channel rings created | ✓ | ✓ | If not enabled |
| PCIe power-on set-up (PERST# handling, PHYs) | ✓ | — | — |

The boot stage arms wakeup timer 1 (the crash notification) before it
resets the cores, and leaves it armed. The admin core disarms it, and
enables the interrupt only once it no longer pends.

### Function state

`Admin::start` loads the persistent resource table (see
[Resources](#resources)). A table that fails its CRC is cleared (with a
warning, except after power-on). A controller that is ready keeps valid
admin queues. After a warm reset, the IO queues are forgotten and every
controller reports `CSTS.CFS`, for the host to reset it.

### Handshake

The boot task runs the handshake with the SP and the HSM core
([messages](ipc.md#start-up-handshake)):

1. The SP sends *prepare release*. The admin core sets up its HSM channels,
   waits (up to 2 s) for the HSM's boot status to read 2 (initialized), and
   tells the HSM to boot normally (acknowledged within 1 s). Then it
   answers the SP.
2. The SP sends *release*. The admin core tells the HSM to start, waits (up
   to 2 s) for its boot status to read 3 (running), and answers the SP.

The SP allows 500 ms for each answer. A failed release keeps the admin core
in the handshake, with no service started; the SP reboots the device. After
a successful release following a firmware-update reset, the admin core
resumes fetching from host queues and unmasks controller events, which the
previous image stopped for the update. The boot task then spawns the
services and ends.

## Functions and resources

### Functions

There are 65 functions: VF0 to VF63 and the PF. They are numbered in two
ways:

| Numbering | PF | VF *n* | Used by |
|---|---|---|---|
| Wire index | 64 | *n* | IPC messages, FLRs, MSI-X, function bit sets (bit *i* = wire index *i*) |
| Controller id | 0 | *n* + 1 | Admin commands (`CNTLID`, target fields), controller registers |

### Resources

There are 65 queue resources, shared by all functions. Each carries one HSM
queue pair and two fast-path queue pairs (even and odd). The PF assigns
resources to itself and to the VFs with Set Resource Count. A function's IO
queue ids map onto the resources it owns, in table order:

| Host queue id | Queue pair |
|---|---|
| 0 | Admin queues |
| 1..=65 | HSM pair on the function's (id − 1)-th resource |
| 256..=385 | Fast-path pair on the function's ((id − 256) / 2)-th resource: even ids the even pair, odd ids the odd pair |

A queue id beyond the function's resource count is rejected. Completion
queue interrupt vectors are 0 for the admin queue, 1..=15 for HSM queues and
16..=31 for fast-path queues.

The resource table persists in shared SRAM across warm and firmware-update
resets: 65 words at offset `0x1004`, then a CRC at `0x1108`. Word *i* is
`owned | function << 8 | queues << 16 | i << 24`, where `function` is the
owner's wire index and `queues` has a bit per allocated queue (submission
queues HSM, even, odd in bits 0 to 2; completion queues in bits 3 to 5).
The CRC is CRC-32 (ISO-HDLC) over the two owner bytes of each entry, a free
entry counting as `[0, 0]`.

### Device queues

On Uno, each function queue maps to a device queue of the queue controller:

| Queue | Group (IO controller) | Device queue | IO channel | Credits |
|---|---|---|---|---|
| Admin | 0 | Controller id (0..=64) | 2 | 1 |
| HSM pair of resource *r* | 0 | 65 + *r* | 3 | 1 |
| Fast-path even pair of resource *r* | 1 | *r* | 0 (resource 64: 1) | 4 |
| Fast-path odd pair of resource *r* | 1 | 65 + *r* | 0 (resource 64: 1) | 4 |

A submission queue and its completion queue share one device queue number,
so the completions of submission queue *N* go to completion queue *N*. The
credits are the commands a submission queue hands out before one comes back.
Doorbells sit in a per-function window (the PF's at `0xC_0000`, VF *n*'s at
`0x1000 × n`): submission queue *q*'s tail doorbell at `8 × q`, its
completion queue's head doorbell 4 bytes later. A function's MSI-X table
index is its wire index; fast-path vectors 16..=31 are programmed as 0..=15.

## Memory

### Admin core DTCM

The image runs entirely from the admin core's DTCM (local address
`0x2000_0000`; the SP sees it at `0x6020_0000`).

| Local address | Size | Contents |
|---|---|---|
| `0x2000_0000` | 128 KB | `.data`, `.bss` and the stack (the top 16 KB, with a 256-byte no-access MPU guard below it) |
| `0x2002_0000` | `0x1FB00` | Vector table, `.text`, `.rodata` |
| `0x2003_FB00` | 4 bytes | Liveliness word |
| `0x2003_FB04` | 1 KB | Crash dump |
| `0x2003_FF04` | `0xFC` | Reserved |

### Shared SRAM

Regions of the IO shared SRAM (`0x6100_0000`) the admin core uses. The
layout is defined in `fw/plat/uno/rdl/soc/gsram_map.rdl`.

| Offset | Contents |
|---|---|
| `0x0AF0` | Firmware package version (32 bytes, written by the SP), for Identify |
| `0x0B10` | SoC identifier (32 bytes, written by the SP), for Identify |
| `0x1004` | Resource table (65 words), CRC at `0x1108` |
| `0x1110` | Boot key table; its first entry holds the security version number Identify reports |
| `0x1FF0` | Descriptor of the debug-log ring the SP collects (ring at `0x2000`) |
| `0x6000` | DOE buffer (4 KB) |
| `0x7000` | HSM boot status |
| `0x7004`–`0x80C3` | IPC rings ([channels](ipc.md#channels)) |
| `0x9000` | Admin channel: ring index shadows, delivered-command ring and free list, 128 command buffers (64 bytes), completion source list and ring, 128 completion buffers (16 bytes) |
| `0xF000` | GDMA channel 0: index shadows, completion ring (32 entries), delivery ring (32 entries) |
| `0x1AC60` | Bounce buffer for host copies (`0x4FE0` bytes) |

The GDMA cannot reach the admin core's DTCM, so host copies go through the
bounce buffer, one at a time, in pieces that never cross a 4 KB host page.
A host range that wraps around the address space is refused. A copy returns
only once the GDMA finished it; the GDMA's completion ring is re-polled
every 100 ms, so a lost interrupt only delays it. A piece the GDMA does not
finish within 2 s means the GDMA is stuck: the admin core resets the GDMA,
which ends the piece, and crashes (see [Faults](#faults)), so that the copy
cannot land in host memory after its function was disabled or reset.

## Faults

The handlers are in `fw/admin/plat/uno/crates/fault`.

- **Own crash** (panic, HardFault, an unexpected exception, a fatal error
  interrupt, a requested test crash other than a hang): the admin core
  masks its interrupts, logs the cause on the UART (in lines containing
  `####`), disables its own crash notification, fires wakeup timer 1 to
  notify the other cores, saves a crash dump in its DTCM slot (failure code
  and registers), flushes the log and halts. The heartbeat stops with it;
  the SP collects the dumps and resets the device.
- **Another core crashed** (wakeup timer 1, IRQ 89): the admin core masks
  its interrupts, disarms the timer, resets the GDMA, stops fetching from
  every host queue, saves an `OtherCore` dump with the interrupted context
  and halts.
- **A fault while handling a crash** (a fault in the crash path itself):
  the core halts at once. The crash dump slot is written at most once.
- **Stack overflow**: a write into the MPU guard below the stack faults; the
  HardFault handler records it as a memory fault.
- **ECC**: a double-bit error in the TCMs or the shared SRAM crashes the
  core.
- **GDMA error**: an error in a descriptor only fails that copy (it completes
  with an error and the command reports a data transfer error). Any other
  GDMA error resets the GDMA and crashes the core.
- **GDMA timeout**: a host copy the GDMA does not finish within 2 s resets
  the GDMA and crashes the core (an explicit failure; the log line reads
  `#### GDMA copy not finished`).
- **Completion timeout**: an admin completion the queue controller does not
  report written within 1 s crashes the core (an explicit failure; the log
  line reads `#### admin completion not posted`): it could still be written
  after its queue is deleted.
- **IO drain timeout**: IO of a function that does not drain within 1.25 s
  when its controller is disabled or reset (NSSR, VF FLR) crashes the core
  (an explicit failure with the reason `IO drain timeout`), as in the
  reference firmware: the HSM must not change a partition with host IO in
  flight.
- **Queue controller error** (an inbound or outbound queue engine error, or
  a parity error of the common block): the admin core masks the queue
  controller's error interrupts, logs their causes (inbound 0 and 1,
  outbound 0 and 1, common) and crashes.
- **Test crash**: the HSM's Trigger Crash request (for the admin core: see
  [Trigger Crash](ipc.md#trigger-crash)). Kinds 1 (hard fault), 2
  (explicit failure) and 3 (panic), and any other value (hard fault), take
  the crash path above. Kind 4 hangs: the core logs, masks interrupts and
  spins, with no crash notification and no dump; only the stopped heartbeat
  shows it.

The platform also provides the FIPS error state (`AdminPlatform::fips_error`:
raise the Mailbox0 error interrupt to the SP and halt, interrupts left
enabled for the SP's crash notification). The admin core enters it when the
HSM's RNG self-test does not report Done in time
([flow](flows.md#rng-self-test-quiesce)).

## Logging

The admin core writes a text log to the UART it shares with the HSM core.
Lines look like `[0:WARN] [1234] message 0x1f 0x0`: the core number (0),
the level (`ERROR`, `WARN` or `INFO`), milliseconds since boot, the message
and its arguments in hexadecimal. Warnings and errors are logged, info
messages (start-up, controller and PCIe events, commands) are not: with
every function busy, the controller events alone would fill the UART.
`MAX_LEVEL` in `fw/admin/plat/uno/drivers/log/src/lib.rs` selects the
messages logged: `Some(Level::Info)` logs info messages too, and `None`
nothing at all, not even on the fault paths. Messages queue in a RAM ring
(32 entries) with their timestamps; the run loop sends them a byte at a
time whenever the UART can take one, so logging never waits. When the
ring is full, a warning or an error takes the place of the oldest queued
info message, and any other message is dropped; a `log: messages dropped`
warning counts them. The fault handlers flush the ring and write
synchronously. The two cores' output is not serialized with
each other.

## Building

From `fw/plat/uno`, `cargo xtask build` builds the HSM, fast-path and admin
firmware. `cargo xtask clippy`, `fmt`, `audit` and `clean` cover the admin
workspace too. To build the admin firmware alone, run
`cargo +<toolchain> build --release` in `fw/admin/plat/uno`, with the
nightly toolchain named by `NIGHTLY_TOOLCHAIN` in
`fw/plat/uno/crates/reggen/src/lib.rs`. The ELF is
`fw/admin/plat/uno/target/thumbv7em-none-eabi/release/tsra_fw_uno_admin_app`.

`cargo xtask build --admin-features <features>` passes features to the
admin build:

| Feature | Effect |
|---|---|
| `tsra_fw_uno_admin_app/fips_validation_hooks` | Validation builds only, with the HSM's feature of the same name (`--features tsra_fw_uno_pal/fips_validation_hooks`); the build refuses it without the HSM's, which would ignore the selected negative self-test. The HSM's alone serve its periodic self-tests |
| `tsra_fw_uno_admin_app/bulk_crypto` | Follows the HSM firmware's `bulk_crypto` (`tsra_fw_uno_app/bulk_crypto`, `tsra_fw_uno_pal/bulk_crypto` or the bare `bulk_crypto` in `--features`): the build adds it, and refuses it (in any spelling) without the HSM's, so the validation self-test selection follows the self-tests that HSM build runs |

`cargo xtask precheck --build` also builds the validation flavor (with the
HSM's test hooks too), before the default flavor that stays in `target/`.

The boot stage loads the image as two blobs, which packaging extracts from
the ELF:

| Blob | Sections | Loaded at | Limit |
|---|---|---|---|
| Code | `.vector_table`, `.text`, `.rodata` | `0x6022_0000` (local `0x2002_0000`) | `0x1FB00` bytes |
| Data | `.data` | `0x6020_0000` (local `0x2000_0000`) | — |

The boot stage copies sections in 16-byte units, so each blob must be at
least 16 bytes and a multiple of 16 bytes: `memory.x` aligns the end of
`.data` to 16 bytes and keeps the application's 16-byte static in `.data`,
and the link checks the size.
The reset handler does not copy `.data` (cortex-m-rt's `skip-data-copy`).
The HSM image's start-up trampoline sends the admin core to the vector
table at `0x2002_0000`.

## Testing

`cargo test -p tsra_fw_admin_core`, from the repository root, runs:

- unit tests of the resource mapping, the Identify data layout and the
  live-migration image layout;
- the scenario tests in `fw/admin/core/tests/scenarios.rs`, which run every
  service of the core against a fake platform (`tests/fake/mod.rs`).

The fake models what the core sees of the device: controller registers, the
queue hardware (one admin command in flight per function, no fetching while
the control path is paused, masked controller events), host memory, the
PCIe controller, the DOE mailbox, and the HSM and SP peers, with a
configurable reply to each HSM request. Time is virtual: `run` polls the
services and the scenario together and advances the clock 1 ms per round,
with a 300 s budget. A failing scenario prints the core's log.

The scenarios cover PF bring-up and the admin commands, IO queue commands
(also misaligned queue bases, and a Delete I/O Submission Queue whose queue
does not drain), an HSM refusing a function, VF resources and commands,
resource counts sent to the HSM (unconfirmed requests, a new VM's GUID, a
shrink the HSM refuses, a VF whose disable the HSM does not confirm, a
ready PF's partition enabled again, no new submission queues until the HSM
confirms, a ready PF's first request after a restart), concurrent commands
of different functions, stale completions and commands of a disabled
controller, host copies and completions that outlast a disable, controller
disable (within the host's time limit, and IO that does not drain) and NVM
subsystem reset, a failed admin queue creation (also undone within the
enable's time limit), a `CC.EN` cleared during the HSM's enable, partitions
the HSM may have left enabled (also not enabled or restored before the HSM
confirms their disable, or the migrate of a subsystem reset, a disable due
across a subsystem reset, and a migrated VF's partition disabled before the
VF changes hands), PERST# (also with a
late HSM acknowledgement, and after a warm reset with the link still
training), PF and VF FLRs (also with IO to drain or that does not drain, a
flow in progress, and on a link that came up without PERST#), TDISP
notifications (priority, time limits, ahead of a reset), stop interface
(also with functions that fail in time, and IO that does not drain),
firmware update (success, a missing reset, a DOE exchange, controller
change or PCIe reset in progress, an inbound engine still fetching, a late
SP reply to a DOE request, a PCIe reset during the HSM's shutdown, a new
DOE exchange refused, failure and drain timeout), the RNG self-test quiesce
(also without Done, with a late one, or with requests at the guard's
expiry), DOE exchanges (also after a warm reset with the link still
training, outlived by an abort or an SP timeout), a live-migration round
trip, a VF Stop whose IO does not drain, a failed VF Save and a VF Restore
that fails its checks, its programming or the disable of a partition left
enabled, and warm and firmware-update resets. A new scenario looks like
this:

```rust
#[test]
fn identify_reports_the_controller_id() {
    let admin = start(Fake::new());
    let fake = admin.pal();
    run(&admin, async {
        enable(fake, PF).await;
        let cqe = exec(fake, PF, IDENTIFY, 0x3000, [1, 0, 0, 0, 0, 0]).await;
        assert_eq!(cqe.status, 0);
        assert_eq!(fake.read_host(0x3000 + 74, 2), [0, 0]);
    });
}
```

CI runs these tests with the rest of the root workspace's tests. The Uno
platform code needs the hardware. Worth exercising there: the TBOR and MBOR
DDI test suites, driver reload, SR-IOV VFs, VF and PF FLR, a host reboot
(PERST#), and an idle period long enough for the HSM's RNG self-test, which
comes roughly every 70 minutes.
