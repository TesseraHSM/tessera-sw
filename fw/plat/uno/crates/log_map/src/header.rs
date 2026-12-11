// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! The decoder headers: one per component, each with one C format string
//! per message number.

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::fmt::Write as _;

use super::Component;
use super::Error;
use super::Map;
use super::Row;

/// Converts a message to a C `printf` format: `{}` to `%u`, `{:x}` to `%x`,
/// `{:#x}` to `0x%x`, `{:08x}` to `%08x`, and `{:#010x}` to `0x%08x`, so each
/// value prints as Rust prints it. `%` becomes `%%`, and `{{` and `}}` become
/// braces.
pub(crate) fn format(message: &str) -> Result<String, Error> {
    convert(message).map(|(text, _)| text)
}

/// The placeholders that the decoder renders, each without its braces, with
/// the C `printf` format that prints its value as Rust does. The Uno log
/// crate checks at compile time that the build's `TSRA_LOG_PLACEHOLDERS`
/// lists only these.
pub const PLACEHOLDERS: [(&str, &str); 5] = [
    ("", "%u"),
    (":x", "%x"),
    (":#x", "0x%x"),
    (":08x", "%08x"),
    (":#010x", "0x%08x"),
];

/// Converts a message as [`format`] does, and counts its placeholders.
pub(crate) fn convert(message: &str) -> Result<(String, usize), Error> {
    let mut out = String::new();
    let mut count = 0;
    let mut chars = message.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' if chars.peek() == Some(&'{') => {
                chars.next();
                out.push('{');
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
                out.push('}');
            }
            '{' => {
                let mut spec = String::new();
                loop {
                    match chars.next() {
                        Some('}') => break,
                        Some(ch) => spec.push(ch),
                        None => {
                            return Err(Error::new(format!(
                                "an unclosed placeholder in {message:?}"
                            )));
                        }
                    }
                }
                let Some((_, printf)) = PLACEHOLDERS.iter().find(|(form, _)| *form == spec) else {
                    let forms: Vec<String> = PLACEHOLDERS
                        .iter()
                        .map(|(form, _)| format!("{{{form}}}"))
                        .collect();
                    let (last, others) = forms.split_last().expect("placeholders");
                    return Err(Error::new(format!(
                        "the placeholder {{{spec}}} in {message:?} isn't {}, or {last}",
                        others.join(", ")
                    )));
                };
                out.push_str(printf);
                count += 1;
            }
            '}' => {
                return Err(Error::new(format!("an unpaired }} in {message:?}")));
            }
            '%' => out.push_str("%%"),
            other => out.push(other),
        }
    }
    Ok((out, count))
}

/// A row's decoder format: `[target] message`, with ` [err:%08x]` for an
/// error code, which the record carries last.
fn slot_format(row: &Row) -> Result<String, Error> {
    let mut text = format!("[{}] {}", row.key.target, format(&row.key.message)?);
    if row.key.kind.has_code() {
        text.push_str(" [err:%08x]");
    }
    Ok(text)
}

/// Escapes text for a C string literal. `??` becomes `?\?`, so that no C
/// compiler reads a trigraph.
fn c_string(text: &str) -> String {
    let mut out = String::new();
    let mut previous = '\0';
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '?' if previous == '?' => out.push_str("\\?"),
            other => out.push(other),
        }
        previous = c;
    }
    out
}

/// What a component's messages come from, for its header's comment.
fn holds(component: Component) -> &'static str {
    match component {
        Component::Core => "the code above the PAL, outside fw/plat/uno",
        Component::Uno => "the Uno platform's code, under fw/plat/uno",
    }
}

/// The include guard of a component's header.
fn guard(component: Component) -> String {
    format!(
        "TSRA_{}_LOG_MESSAGES_H",
        component.name().to_ascii_uppercase()
    )
}

/// The start of a component's header: the copyright block, the comment, and
/// the include guard.
fn preamble(component: Component) -> String {
    let name = component.name();
    let holds = holds(component);
    let file = component.file_name();
    let guard = guard(component);
    format!(
        "/*
 * Copyright (c) Microsoft Corporation.
 * Licensed under the MIT License.
 */

/*
 * The HSP debug-log messages of the tessera-sw CP1 firmware's {name}
 * component, for the decoder. The {name} component holds the messages
 * of {holds}.
 *
 * Each component of the message map has its own header, named
 * tsra_<component>_log_messages.h. This one is generated from
 * fw/plat/uno/fw/pal/log_map/{file} by `cargo xtask log-map` in
 * fw/plat/uno. Do not edit.
 *
 * A record is three little-endian 32-bit words: the descriptor, then two
 * values. The descriptor holds the severity, the component, and the message
 * number, one byte each from the lowest up, then a zero byte. Each message
 * below is a printf format for the record's two values, in order. A
 * deprecated message is one that no image built by `cargo xtask log-map`
 * logs anymore, test-hook images included; its number keeps its meaning.
 */

#ifndef {guard}
#define {guard}

"
    )
}

/// Writes `component`'s decoder header for a map. `used` holds the token
/// symbols that any of the map tool's images refers to.
pub(crate) fn write(
    map: &Map,
    component: Component,
    used: &BTreeSet<String>,
) -> Result<String, Error> {
    let mut slots: BTreeMap<u8, (String, bool)> = BTreeMap::new();
    for row in map.rows().filter(|row| row.component == component) {
        let text = c_string(&slot_format(row)?);
        let in_use = used.contains(&row.key.symbol());
        let slot = slots
            .entry(row.number)
            .or_insert_with(|| (text.clone(), false));
        if slot.0 != text {
            return Err(Error::new(format!(
                "number {} in component {} has two texts: {:?} and {text:?}",
                row.number,
                component.name(),
                slot.0
            )));
        }
        slot.1 |= in_use;
    }
    let name = component.name();
    let mut out = preamble(component);
    let _ = writeln!(
        out,
        "#define TSRA_LOG_COMPONENT_{} {:#04X}",
        name.to_ascii_uppercase(),
        component.value()
    );
    let _ = writeln!(
        out,
        "\nstatic const char *const tsra_log_{name}_messages[256] = {{"
    );
    for (number, (text, in_use)) in &slots {
        let note = if *in_use {
            ""
        } else {
            " // Deprecated message"
        };
        let _ = writeln!(out, "    [{number}] = \"{text}\",{note}");
    }
    if slots.is_empty() {
        out.push_str("    0,\n");
    }
    out.push_str("};\n");
    let _ = writeln!(out, "\n#endif /* {} */", guard(component));
    Ok(out)
}
