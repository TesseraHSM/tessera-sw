// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Decode and execute `TestAction::TriggerEccError`.
//!
//! Supported injections:
//!
//! - `DtcmDoubleBit` for `Admin`: sets CP0's D1TCM ECC flip mask and leaves it
//!   set. Admin's next D1TCM write is stored with a double-bit error, and its
//!   read raises `CP0_DTCM_ERROR`, which CP1 handles.
//! - `DtcmDoubleBit` for `Hsm`: stores a double-bit error in CP1's reserved
//!   DTCM word and reads it back, raising CP1's DTCM error (handled by Admin).
//! - `ItcmDoubleBit`: stores a double-bit error in a reserved ITCM doubleword
//!   through CP0's ITCM flip mask (the ITCM is shared and controlled by CP0)
//!   and reads it back. The target core is not used.
//!
//! - `CdmaSingleBit` and `CdmaEccErrIntrCount`: with `bulk_crypto` and
//!   `tsra_test_hooks_cdma_ecc_err`, arm a correctable CDMA key-vault ECC
//!   error and report the key-vault reloads (see `super::cdma_ecc`). Otherwise
//!   they return [`HsmError::UnsupportedCmd`].
//!
//! `GsramDoubleBit` is defined but not implemented and returns
//! [`HsmError::UnsupportedCmd`]; unknown types and other DTCM target cores
//! return [`HsmError::InvalidArg`].
//!
//! While a flip mask is set, every write to that TCM is stored with bad ECC.
//! The injection routines therefore live in GSRAM (input section
//! `.text.test_hooks.tcm_ecc`, which `gsram.x` places in the `.gsram_text`
//! output section in `HSM_CODE`, loaded by 1SP) and use only registers, so
//! nothing but the target word is accessed in TCM while a mask is set. The
//! CP1-local injections clear the mask before reading the target back.
//!
//! The wire enums and request map mirror the host test-hooks definitions
//! locally so the PAL remains independent of the host crate.

use core::convert::Infallible;

use open_enum::open_enum;
use tsra_fw_ddi_mbor::MborDecoder;
use tsra_fw_ddi_mbor_derive::Ddi;
use tsra_fw_hsm_pal_traits::HsmDmaBuf;
use tsra_fw_hsm_pal_traits::HsmError;
use tsra_fw_hsm_pal_traits::HsmResult;
use tsra_fw_uno_trace::tracing::*;

#[cfg(all(feature = "bulk_crypto", feature = "tsra_test_hooks_cdma_ecc_err"))]
use super::cdma_ecc;
use super::common::DdiTestActionSocCpuId;
use super::common::ReqHdr;
use super::common::impl_open_enum_mbor;
use super::test_action::decode_payload;
#[cfg(all(feature = "bulk_crypto", feature = "tsra_test_hooks_cdma_ecc_err"))]
use super::test_action::encode_result;
use crate::UnoHsmIo;
use crate::pal::UnoHsmPal;

/// On-wire ECC error type, matching the host `DdiTestActionEccErrorType`.
#[open_enum]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u32)]
enum DdiTestActionEccErrorType {
    /// DTCM double-bit error.
    DtcmDoubleBit = 1,
    /// ITCM double-bit error.
    ItcmDoubleBit = 2,
    /// GSRAM double-bit error.
    GsramDoubleBit = 3,
    /// CDMA single-bit error.
    CdmaSingleBit = 4,
    /// CDMA ECC-error interrupt-count query.
    CdmaEccErrIntrCount = 5,
}

impl_open_enum_mbor!(DdiTestActionEccErrorType);

/// Wire request for `TestAction::TriggerEccError`.
///
/// Mirrors the host test-hooks `DdiTestActionEccErrorInfo` field-for-field
/// without introducing a PAL-to-host dependency.
#[derive(Debug, Ddi)]
#[ddi(map)]
struct DdiTestActionEccErrorInfo {
    /// Requested ECC error type.
    #[ddi(id = 1)]
    ecc_error_type: DdiTestActionEccErrorType,
    /// Core whose TCM receives the error.
    #[ddi(id = 2)]
    cpu_id: DdiTestActionSocCpuId,
}

/// Validated TCM ECC injection.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
#[repr(u32)]
enum TcmEccInjection {
    /// Double-bit error in CP0 (Admin) D1TCM.
    AdminDtcm = 0,
    /// Double-bit error in CP1 (HSM) D1TCM.
    HsmDtcm = 1,
    /// Double-bit error in the shared ITCM.
    Itcm = 2,
}

/// Validated `TriggerEccError` action.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum EccAction {
    /// TCM double-bit injection; never completes.
    Tcm(TcmEccInjection),
    /// Arm a correctable CDMA key-vault ECC error.
    #[cfg(all(feature = "bulk_crypto", feature = "tsra_test_hooks_cdma_ecc_err"))]
    CdmaSingleBit,
    /// Report the key-vault reloads done since boot.
    #[cfg(all(feature = "bulk_crypto", feature = "tsra_test_hooks_cdma_ecc_err"))]
    CdmaReloadCount,
}

/// Decode, validate, and execute `TestAction::TriggerEccError`.
///
/// A successful TCM injection never produces a completion; see [`execute`].
/// The CDMA types complete normally.
pub(super) async fn dispatch<'p>(
    pal: &'p UnoHsmPal,
    io: &UnoHsmIo,
    hdr: &ReqHdr,
    decoder: &mut MborDecoder<'_>,
    request_field_count: u8,
    request_len: usize,
) -> HsmResult<&'p HsmDmaBuf> {
    let _ = (pal, io, hdr);
    match decode_request(decoder, request_field_count, request_len)? {
        EccAction::Tcm(injection) => execute(injection).await.map(|never| match never {}),
        #[cfg(all(feature = "bulk_crypto", feature = "tsra_test_hooks_cdma_ecc_err"))]
        EccAction::CdmaSingleBit => {
            // Encode the reply before arming, so the injection is consumed by
            // a fast-path key-vault access rather than by this command.
            let resp = encode_result(pal, io, hdr, None)?;
            info!("test_hooks", "TriggerEccError CDMA correctable");
            cdma_ecc::inject_correctable();
            Ok(resp)
        }
        #[cfg(all(feature = "bulk_crypto", feature = "tsra_test_hooks_cdma_ecc_err"))]
        EccAction::CdmaReloadCount => encode_result(pal, io, hdr, Some(cdma_ecc::reload_count())),
    }
}

fn decode_request(
    decoder: &mut MborDecoder<'_>,
    request_field_count: u8,
    request_len: usize,
) -> HsmResult<EccAction> {
    let wire_request: DdiTestActionEccErrorInfo =
        decode_payload(decoder, request_field_count, request_len)?;

    match wire_request.ecc_error_type {
        DdiTestActionEccErrorType::DtcmDoubleBit => match wire_request.cpu_id {
            DdiTestActionSocCpuId::Admin => Ok(EccAction::Tcm(TcmEccInjection::AdminDtcm)),
            DdiTestActionSocCpuId::Hsm => Ok(EccAction::Tcm(TcmEccInjection::HsmDtcm)),
            _ => Err(HsmError::InvalidArg),
        },
        DdiTestActionEccErrorType::ItcmDoubleBit => Ok(EccAction::Tcm(TcmEccInjection::Itcm)),
        DdiTestActionEccErrorType::GsramDoubleBit => Err(HsmError::UnsupportedCmd),
        #[cfg(all(feature = "bulk_crypto", feature = "tsra_test_hooks_cdma_ecc_err"))]
        DdiTestActionEccErrorType::CdmaSingleBit => Ok(EccAction::CdmaSingleBit),
        #[cfg(all(feature = "bulk_crypto", feature = "tsra_test_hooks_cdma_ecc_err"))]
        DdiTestActionEccErrorType::CdmaEccErrIntrCount => Ok(EccAction::CdmaReloadCount),
        #[cfg(not(all(feature = "bulk_crypto", feature = "tsra_test_hooks_cdma_ecc_err")))]
        DdiTestActionEccErrorType::CdmaSingleBit
        | DdiTestActionEccErrorType::CdmaEccErrIntrCount => Err(HsmError::UnsupportedCmd),
        _ => Err(HsmError::InvalidArg),
    }
}

/// Inject the error, then park the command.
///
/// The command must never produce a completion: the injected error takes a
/// core down and the SP resets the CP, so answering the host would race that
/// reset and could hand back a success. A future that never resolves parks
/// the command, as `TriggerCrash` does for remote cores. The host observes
/// the resulting IO abort.
async fn execute(injection: TcmEccInjection) -> HsmResult<Infallible> {
    info!(
        "test_hooks",
        "TriggerEccError injection {}", injection as u32
    );
    inject(injection)?;
    core::future::pending().await
}

#[cfg(not(target_arch = "arm"))]
fn inject(_injection: TcmEccInjection) -> HsmResult<()> {
    Err(HsmError::UnsupportedCmd)
}

#[cfg(target_arch = "arm")]
use gsram::inject;

/// Injection routines executed from GSRAM and their TCM targets.
#[cfg(target_arch = "arm")]
#[allow(unsafe_code)]
mod gsram {
    use tsra_fw_hsm_pal_traits::HsmError;
    use tsra_fw_hsm_pal_traits::HsmResult;
    use tsra_fw_uno_reg_soc::dual_cp_m7::CP0_CTL_ERRINJ;
    use tsra_fw_uno_reg_soc::dual_cp_m7::CP0_CTL_ERRINJ_OFFSET;
    use tsra_fw_uno_reg_soc::dual_cp_m7::CP1_CTL_ERRINJ;
    use tsra_fw_uno_reg_soc::dual_cp_m7::CP1_CTL_ERRINJ_OFFSET;
    use tsra_fw_uno_reg_soc::dual_cp_m7::DUAL_CP_M7_BASE;
    use tsra_fw_uno_reg_soc::hsm_dtcm::HSM_DTCM_BASE;
    use tsra_fw_uno_reg_soc::hsm_dtcm::RSVD_OFFSET;
    use tsra_fw_uno_reg_soc::io_gsram::HSM_CODE_OFFSET;
    use tsra_fw_uno_reg_soc::io_gsram::HSM_CODE_SIZE;
    use tsra_fw_uno_reg_soc::io_gsram::IO_GSRAM_BASE;

    use super::TcmEccInjection;

    /// First word of the injection routines' GSRAM section. Reading it back
    /// from GSRAM proves 1SP loaded the code before any routine is called.
    const GSRAM_TEXT_MAGIC: u32 = 0x5458_5347;

    /// ECC bits flipped by an injection: two bits make a double-bit error.
    const DOUBLE_BIT_ECC_FLIP: u32 = 0b11;

    /// CP1 DTCM injection target: the first word of the reserved DTCM tail.
    const DTCM_TARGET: u32 = HSM_DTCM_BASE + RSVD_OFFSET;

    // The D1TCM bank holds the words whose address bit 2 is set.
    const _: () = assert!(DTCM_TARGET & 0x4 != 0);

    core::arch::global_asm!(
        ".pushsection .text.test_hooks.tcm_ecc, \"ax\", %progbits",
        ".balign 4",
        ".global UNO_GSRAM_TEXT_MAGIC",
        "UNO_GSRAM_TEXT_MAGIC:",
        ".word {magic}",
        "",
        // fn(errinj: *mut u32, value: u32)
        // Set a flip mask and leave it set.
        ".global uno_gsram_tcm_ecc_arm",
        ".type uno_gsram_tcm_ecc_arm, %function",
        ".thumb_func",
        "uno_gsram_tcm_ecc_arm:",
        "    str r1, [r0]",
        "    dsb sy",
        "    bx lr",
        ".size uno_gsram_tcm_ecc_arm, . - uno_gsram_tcm_ecc_arm",
        "",
        // fn(errinj: *mut u32, value: u32, target: *mut u32)
        // Set the D1TCM flip mask, store a word, clear the mask, read it back.
        // Interrupts stay masked while the flip mask is set, so no exception
        // frame or ISR write lands on the DTCM stack with bad ECC.
        ".global uno_gsram_dtcm_ecc_inject",
        ".type uno_gsram_dtcm_ecc_inject, %function",
        ".thumb_func",
        "uno_gsram_dtcm_ecc_inject:",
        "    mrs r12, PRIMASK",
        "    cpsid i",
        "    str r1, [r0]",
        "    dsb sy",
        "    movs r3, #0xff",
        "    str r3, [r2]",
        "    dsb sy",
        "    movs r3, #0",
        "    str r3, [r0]",
        "    dsb sy",
        "    msr PRIMASK, r12",
        "    ldr r3, [r2]",
        "    dsb sy",
        "    bx lr",
        ".size uno_gsram_dtcm_ecc_inject, . - uno_gsram_dtcm_ecc_inject",
        "",
        // fn(errinj: *mut u32, value: u32, target: *mut u32)
        // Clear and set the ITCM flip mask, rewrite the target word, clear
        // the mask, read it back.
        ".global uno_gsram_itcm_ecc_inject",
        ".type uno_gsram_itcm_ecc_inject, %function",
        ".thumb_func",
        "uno_gsram_itcm_ecc_inject:",
        "    movs r3, #0",
        "    str r3, [r0]",
        "    str r1, [r0]",
        "    dsb sy",
        "    ldr r3, [r2]",
        "    str r3, [r2]",
        "    dsb sy",
        "    movs r3, #0",
        "    str r3, [r0]",
        "    dsb sy",
        "    ldr r3, [r2]",
        "    dsb sy",
        "    bx lr",
        ".size uno_gsram_itcm_ecc_inject, . - uno_gsram_itcm_ecc_inject",
        ".popsection",
        "",
        // Reserved ITCM doubleword (the ITCM ECC granule). Loaded with the
        // image so its ECC is valid; the 32-byte guards keep instruction
        // prefetch past neighbouring code off the target.
        ".pushsection .text.uno_itcm_ecc_target, \"ax\", %progbits",
        ".balign 8",
        ".space 32",
        ".global UNO_ITCM_ECC_TARGET",
        "UNO_ITCM_ECC_TARGET:",
        ".space 8",
        ".space 32",
        ".popsection",
        magic = const GSRAM_TEXT_MAGIC,
    );

    unsafe extern "C" {
        static UNO_GSRAM_TEXT_MAGIC: u32;
        static mut UNO_ITCM_ECC_TARGET: [u32; 2];
        fn uno_gsram_tcm_ecc_arm(errinj: *mut u32, value: u32);
        fn uno_gsram_dtcm_ecc_inject(errinj: *mut u32, value: u32, target: *mut u32);
        fn uno_gsram_itcm_ecc_inject(errinj: *mut u32, value: u32, target: *mut u32);
    }

    /// Confirm the injection routines are linked into GSRAM `HSM_CODE` and
    /// were loaded.
    ///
    /// Returns [`HsmError::InternalError`] if the linker placement disagrees
    /// with the GSRAM map or the image was packaged without the section.
    fn ensure_gsram_text_loaded() -> HsmResult<()> {
        let magic = &raw const UNO_GSRAM_TEXT_MAGIC;
        let start = IO_GSRAM_BASE + HSM_CODE_OFFSET;
        if !(start..start + HSM_CODE_SIZE).contains(&(magic as u32)) {
            return Err(HsmError::InternalError);
        }
        // SAFETY: `magic` is an aligned word inside GSRAM HSM_CODE, which
        // 1SP initializes at boot.
        if unsafe { core::ptr::read_volatile(magic) } != GSRAM_TEXT_MAGIC {
            return Err(HsmError::InternalError);
        }
        Ok(())
    }

    /// Run `injection` from GSRAM.
    ///
    /// Returns once the target has been read back; a fault or ECC interrupt
    /// raised by that read may preempt the return.
    pub(super) fn inject(injection: TcmEccInjection) -> HsmResult<()> {
        ensure_gsram_text_loaded()?;

        let cp0_errinj = (DUAL_CP_M7_BASE + CP0_CTL_ERRINJ_OFFSET) as *mut u32;
        let cp1_errinj = (DUAL_CP_M7_BASE + CP1_CTL_ERRINJ_OFFSET) as *mut u32;

        // SAFETY: each routine is a register-only leaf in GSRAM `HSM_CODE`,
        // checked loaded above. The ERRINJ pointers address the DualCpM7 MMIO
        // block. The HSM DTCM and ITCM routines target reserved TCM words
        // nothing else uses and clear their flip mask before returning.
        // `AdminDtcm` leaves CP0's D1TCM flip mask set, so Admin's D1TCM writes
        // get double-bit errors: the intended fault. The SP's recovery warm
        // reset returns `CP0_CTL_ERRINJ` to 0.
        unsafe {
            match injection {
                TcmEccInjection::AdminDtcm => uno_gsram_tcm_ecc_arm(
                    cp0_errinj,
                    CP0_CTL_ERRINJ::ERRINJ_D1TCM.val(DOUBLE_BIT_ECC_FLIP).value,
                ),
                TcmEccInjection::HsmDtcm => uno_gsram_dtcm_ecc_inject(
                    cp1_errinj,
                    CP1_CTL_ERRINJ::ERRINJ_D1TCM.val(DOUBLE_BIT_ECC_FLIP).value,
                    DTCM_TARGET as *mut u32,
                ),
                TcmEccInjection::Itcm => uno_gsram_itcm_ecc_inject(
                    cp0_errinj,
                    CP0_CTL_ERRINJ::ERRINJ_ITCM.val(DOUBLE_BIT_ECC_FLIP).value,
                    (&raw mut UNO_ITCM_ECC_TARGET).cast(),
                ),
            }
        }
        Ok(())
    }
}
