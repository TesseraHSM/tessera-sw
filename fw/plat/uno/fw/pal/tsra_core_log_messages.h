/*
 * Copyright (c) Microsoft Corporation.
 * Licensed under the MIT License.
 */

/*
 * The HSP debug-log messages of the tessera-sw CP1 firmware's core
 * component, for the decoder. The core component holds the messages
 * of the code above the PAL, outside fw/plat/uno.
 *
 * Each component of the message map has its own header, named
 * tsra_<component>_log_messages.h. This one is generated from
 * fw/plat/uno/fw/pal/log_map/core.tsv by `cargo xtask log-map` in
 * fw/plat/uno. Do not edit.
 *
 * A record is three little-endian 32-bit words: the descriptor, then two
 * values. The descriptor holds the severity, the component, and the message
 * number, one byte each from the lowest up, then a zero byte. Each message
 * below is a printf format for the record's two values, in order. A
 * deprecated message is one that no image built by `cargo xtask log-map`
 * logs anymore, test-hook images included; its number keeps its meaning.
 */

#ifndef TSRA_CORE_LOG_MESSAGES_H
#define TSRA_CORE_LOG_MESSAGES_H

#define TSRA_LOG_COMPONENT_CORE 0xF9

static const char *const tsra_log_core_messages[256] = {
    [0] = "[core] failed to fault the IO's poisoned partition [err:%08x]",
    [1] = "[core] undo walk poisoned the IO's partition [err:%08x]",
    [2] = "[core] handle_op failed [err:%08x]",
};

#endif /* TSRA_CORE_LOG_MESSAGES_H */
