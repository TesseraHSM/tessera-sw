// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! SoC services of the admin core: block resets, the FIPS error mailbox,
//! the liveliness word, words in shared SRAM, and the stack guard.

#![no_std]
#![allow(unsafe_code)]

use tock_registers::interfaces::ReadWriteable;
use tock_registers::interfaces::Readable;
use tock_registers::interfaces::Writeable;
use tsra_fw_static_ref::StaticRef;
use tsra_fw_uno_reg_soc::admin_dtcm;
use tsra_fw_uno_reg_soc::bcp::BCP_BASE;
use tsra_fw_uno_reg_soc::bcp::regs::BcpRegs;
use tsra_fw_uno_reg_soc::hsm_dtcm::NEGATIVE_SELF_TEST_ID_OFFSET;
use tsra_fw_uno_reg_soc::io_gsram::*;
use tsra_fw_uno_reg_soc::por::POR_BASE;
use tsra_fw_uno_reg_soc::por::RESET_CONTROL;
use tsra_fw_uno_reg_soc::por::regs::PorRegs;
use tsra_fw_uno_reg_soc::sys_mbx::S2H_MBX_INSTS;
use tsra_fw_uno_reg_soc::sys_mbx::SYS_MBX_BASE;
use tsra_fw_uno_reg_soc::sys_mbx::regs::SysMbxRegs;
use tsra_fw_uno_reg_soc::tcon::TCON_BASE;
use tsra_fw_uno_reg_soc::tcon::regs::TconRegs;

// SAFETY: fixed MMIO address of the reset controller, always mapped.
const POR: StaticRef<PorRegs> = unsafe { StaticRef::new(POR_BASE as *const PorRegs) };
// SAFETY: fixed MMIO address of Mailbox0, always mapped.
const MBX: StaticRef<SysMbxRegs> = unsafe { StaticRef::new(SYS_MBX_BASE as *const SysMbxRegs) };
// SAFETY: fixed MMIO address of the bulk crypto block, always mapped.
const BCP: StaticRef<BcpRegs> = unsafe { StaticRef::new(BCP_BASE as *const BcpRegs) };
// SAFETY: fixed MMIO address of the timer controller, always mapped.
const TCON: StaticRef<TconRegs> = unsafe { StaticRef::new(TCON_BASE as *const TconRegs) };

/// The wakeup timer control word (crash notification state).
pub fn wakeup_ctrl() -> u32 {
    TCON.wakeup_ctrl.get()
}

/// Core clock, for busy waits.
const CORE_HZ: u32 = 450_000_000;

/// Waits at least `us` microseconds without yielding.
#[inline(always)]
pub fn delay_us(us: u32) {
    cortex_m::asm::delay(us.saturating_mul(CORE_HZ / 1_000_000));
}

/// A word of shared SRAM.
pub fn gsram_read(offset: u32) -> u32 {
    // SAFETY: `offset` names a word of the shared SRAM map, always mapped.
    unsafe { ((IO_GSRAM_BASE + offset) as *const u32).read_volatile() }
}

/// Writes a word of shared SRAM.
pub fn gsram_write(offset: u32, value: u32) {
    // SAFETY: as in `gsram_read`; the admin core owns the words it writes.
    unsafe { ((IO_GSRAM_BASE + offset) as *mut u32).write_volatile(value) }
}

fn gsram_bytes<const N: usize>(offset: u32) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        // SAFETY: as in `gsram_read`; byte reads of SP-written data.
        *b = unsafe { ((IO_GSRAM_BASE + offset + i as u32) as *const u8).read_volatile() };
    }
    out
}

/// Pulses the GDMA block reset.
pub fn reset_gdma() {
    POR.reset_control.modify(RESET_CONTROL::RST_GDMA::SET);
    POR.reset_control.modify(RESET_CONTROL::RST_GDMA::CLEAR);
}

/// Raises the error interrupt of Mailbox0 to the SP (FIPS error state).
pub fn raise_mailbox_error() {
    // Write-1-to-set: writing only this bit leaves the others alone.
    MBX.s2h_mbx_insts.write(S2H_MBX_INSTS::ERR_BIT::SET);
}

/// Tells the SP this core is alive. The SP checks and clears the word
/// about once a second.
pub fn heartbeat() {
    let addr = admin_dtcm::ADMIN_DTCM_BASE + admin_dtcm::CORE_RUN_STATUS_OFFSET;
    // SAFETY: the liveliness word is reserved at the top of this core's
    // DTCM, outside the linked image.
    unsafe { (addr as *mut u32).write_volatile(1) }
}

/// The HSM's boot status: 2 = ready for the handshake, 3 = running.
pub fn hsm_boot_status() -> u32 {
    gsram_read(BOOT_STATUS_OFFSET)
}

/// Zeroes the bulk-crypto key vault.
pub fn zeroize_key_vault() {
    for word in BCP.key_vault.iter() {
        word.set(0);
    }
}

/// The firmware package version string (SP-provided).
pub fn fw_version() -> [u8; 32] {
    gsram_bytes(FW_PACKAGE_VERSION_OFFSET)
}

/// The SoC identifier (SP-provided).
pub fn soc_id() -> [u8; 32] {
    gsram_bytes(SOC_ID_OFFSET)
}

/// The firmware security version number: the first boot key table entry
/// is `{valid: u8, svn: [u8; 8], ..}`.
pub fn svn() -> [u8; 8] {
    gsram_bytes(BKS_TABLE_OFFSET + 1)
}

/// Initializes the debug-log ring the SP collects from this core: 170
/// records, empty, no overflows.
pub fn init_sp_log_ring() {
    gsram_write(CP0_LOG_RING_DESC_OFFSET, CP0_LOG_RING_COUNT);
    gsram_write(CP0_LOG_RING_DESC_OFFSET + 4, 0);
    gsram_write(CP0_LOG_RING_DESC_OFFSET + 8, 0);
    gsram_write(CP0_LOG_RING_DESC_OFFSET + 12, 0);
}

/// Entries of the persistent resource table.
pub const RES_TABLE_ENTRIES: usize = ADMIN_RES_TABLE_COUNT as usize;

/// Reads the persistent resource table and its stored CRC.
pub fn res_table_read() -> ([u32; RES_TABLE_ENTRIES], u32) {
    let mut table = [0u32; RES_TABLE_ENTRIES];
    for (i, entry) in table.iter_mut().enumerate() {
        *entry = gsram_read(ADMIN_RES_TABLE_OFFSET + i as u32 * ADMIN_RES_TABLE_STRIDE);
    }
    (table, gsram_read(ADMIN_RES_TABLE_CRC_OFFSET))
}

/// Writes the persistent resource table and its CRC.
pub fn res_table_write(table: &[u32; RES_TABLE_ENTRIES], crc: u32) {
    for (i, entry) in table.iter().enumerate() {
        gsram_write(
            ADMIN_RES_TABLE_OFFSET + i as u32 * ADMIN_RES_TABLE_STRIDE,
            *entry,
        );
    }
    gsram_write(ADMIN_RES_TABLE_CRC_OFFSET, crc);
}

/// The HSM's DTCM as the other cores reach it (see `dtcm_map.rdl`).
const HSM_DTCM_GLOBAL_BASE: u32 = 0x6060_0000;

/// Takes the SP's negative self-test request (validation builds), leaving
/// none.
pub fn take_negative_self_test_request() -> u32 {
    let request = gsram_read(NEGATIVE_SELF_TEST_OFFSET);
    gsram_write(NEGATIVE_SELF_TEST_OFFSET, 0);
    request
}

/// Selects the self-test the HSM makes fail, `u32::MAX` for none
/// (validation builds).
pub fn select_hsm_negative_self_test(id: u32) {
    let word = HSM_DTCM_GLOBAL_BASE + NEGATIVE_SELF_TEST_ID_OFFSET;
    // SAFETY: the HSM DTCM word reserved for this selection, always mapped.
    unsafe { (word as *mut u32).write_volatile(id) }
}

unsafe extern "C" {
    /// Start of the no-access region below the stack (memory.x).
    static __stack_guard__: u8;
}

/// Makes the 256 bytes below the stack inaccessible, so a stack overflow
/// faults instead of overwriting statics.
pub fn init_stack_guard() {
    // MPU region 7: no access, execute never, 256 bytes.
    const REGION: u32 = 7;
    const RASR: u32 = 1 << 28 | (8 - 1) << 1 | 1;
    let base = core::ptr::addr_of!(__stack_guard__) as u32;
    // SAFETY: MPU and SCB are architectural; the guard covers no live data.
    unsafe {
        let mpu = &*cortex_m::peripheral::MPU::PTR;
        mpu.rnr.write(REGION);
        mpu.rbar.write(base & !0xFF);
        mpu.rasr.write(RASR);
        // Default memory map for everything else; on.
        mpu.ctrl.write(1 << 2 | 1);
        let scb = &*cortex_m::peripheral::SCB::PTR;
        // MemManage faults enabled.
        scb.shcsr.modify(|v| v | 1 << 16);
    }
    cortex_m::asm::dsb();
    cortex_m::asm::isb();
}
