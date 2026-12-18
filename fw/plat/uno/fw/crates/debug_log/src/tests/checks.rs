// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests the debug-log checks with Uno's log policy, and the value
//! conversions.
//!
//! These tests call the functions that a call with debug-log output runs: the
//! checks run at compile time, and the conversions at run time.

use tsra_fw_hsm_core_tracing::__dl;

use crate::UnoLogPolicy;

#[test]
fn a_target_is_lowercase_letters_digits_and_underscores() {
    for target in ["core", "iic", "op_status", "fips", "x", "pqc2_timeout"] {
        assert!(__dl::target_ok(target), "{target:?}");
    }
    for target in [
        "",
        "Core",
        "op-status",
        "op status",
        "op:x",
        "\u{e9}",
        "core\n",
    ] {
        assert!(!__dl::target_ok(target), "{target:?}");
    }
}

#[test]
fn a_message_keeps_to_what_a_linker_script_and_a_link_error_carry() {
    for message in [
        "boot complete",
        "  MemManage: IACCVIOL",
        "slot {} fell back",
        "50% done",
        "{{literal}}",
        "x",
    ] {
        assert!(__dl::message_ok(message), "{message:?}");
    }
    for message in [
        "",
        "trailing space ",
        "say \"hi\"",
        "back\\slash",
        "tab\there",
        "line\nbreak",
        "delete\u{7f}",
    ] {
        assert!(!__dl::message_ok(message), "{message:?}");
    }
}

#[test]
fn placeholders_count_the_five_forms() {
    let placeholders = __dl::placeholders::<UnoLogPolicy>;
    assert_eq!(placeholders("no values"), 0);
    assert_eq!(placeholders("depth={}"), 1);
    assert_eq!(placeholders("a={:x} b={:#x}"), 2);
    assert_eq!(placeholders("{:08x}{:#010x}"), 2);
    assert_eq!(placeholders("{{}} and {{ }}"), 0);
    assert_eq!(placeholders("{{{}}}"), 1);
}

#[test]
fn placeholders_reject_every_other_form() {
    for message in [
        "{:?}", "{0}", "{name}", "{:X}", "{:#X}", "{:8x}", "{:010x}", "{:#08x}", "{:>4}", "{", "}",
        "{:x", "a}b", "{}}",
    ] {
        assert_eq!(
            __dl::placeholders::<UnoLogPolicy>(message),
            usize::MAX,
            "{message:?}"
        );
    }
}

#[test]
fn a_record_holds_two_32_bit_values() {
    assert!(__dl::fits::<UnoLogPolicy>(1));
    assert!(__dl::fits::<UnoLogPolicy>(32));
    assert!(!__dl::fits::<UnoLogPolicy>(64));
    assert!(!__dl::fits::<UnoLogPolicy>(0));
    assert!(__dl::values_ok::<UnoLogPolicy>(2, 0));
    assert!(__dl::values_ok::<UnoLogPolicy>(1, 1));
    assert!(!__dl::values_ok::<UnoLogPolicy>(3, 0));
    assert!(!__dl::values_ok::<UnoLogPolicy>(2, 1));
    assert!(__dl::form_ok::<UnoLogPolicy>("t", "{} {:x}", 2));
    assert!(!__dl::form_ok::<UnoLogPolicy>("t", "{:?}", 1));
}

#[test]
fn values_convert_to_u32_without_loss() {
    fn word<T>(value: &T) -> u64
    where
        UnoLogPolicy: __dl::HsmLogValue<T>,
    {
        __dl::strict_word::<UnoLogPolicy, T>(value)
    }
    assert_eq!(word(&u32::MAX), 0xFFFF_FFFF);
    assert_eq!(word(&0_u32), 0);
    assert_eq!(word(&u16::MAX), 0xFFFF);
    assert_eq!(word(&u8::MAX), 0xFF);
    assert_eq!(word(&true), 1);
    assert_eq!(word(&false), 0);
    let depth = 7_u32;
    assert_eq!(word(&&depth), 7);
}

#[test]
fn a_site_marker_holds_the_text() {
    const SITE: &str = "src/io.rs:438";
    let marker: [u8; SITE.len()] = __dl::site(SITE);
    assert_eq!(&marker, SITE.as_bytes());
}
