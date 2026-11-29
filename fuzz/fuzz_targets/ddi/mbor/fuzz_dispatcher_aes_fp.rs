// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![no_main]

use std::cell::RefCell;
use std::net::TcpStream;
use std::sync::OnceLock;
use std::time::Duration;

use libfuzzer_sys::arbitrary;
use libfuzzer_sys::arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use tsra_ddi_sock_proto::Request;
use tsra_ddi_sock_proto::Response;
use tsra_ddi_sock_proto::bulk::*;

#[derive(Debug, Arbitrary)]
struct FuzzInput {
    xts: bool,
    decrypt: bool,
    session_id: u16,
    short_app_id: u8,
    key_id1: u32,
    key_id2: u32,
    data_unit: u8,
    tweak: [u8; 16],
    iv: [u8; 12],
    tag: [u8; 16],
    aad_len: u32,
    aligned_aad_len: u32,
    source: Vec<u8>,
    destination_len: u16,
}

fuzz_target!(|input: FuzzInput| {
    if input.source.len() > tsra_ddi_sock_proto::MAX_DMA_BUFFER as usize
        || u32::from(input.destination_len) > tsra_ddi_sock_proto::MAX_DMA_BUFFER
    {
        return;
    }
    let params = if input.xts {
        BulkParams::Xts(XtsParams {
            dul: match input.data_unit % 4 {
                0 => XtsDul::Full,
                1 => XtsDul::B512,
                2 => XtsDul::B4096,
                _ => XtsDul::B8192,
            },
            key_id1: input.key_id1,
            key_id2: input.key_id2,
            tweak: input.tweak,
        })
    } else {
        BulkParams::Gcm(GcmParams {
            key_id: input.key_id1,
            aad_len: input.aad_len,
            aligned_aad_len: input.aligned_aad_len,
            tag: input.tag,
            iv: input.iv,
            tail: None,
        })
    };
    let sqe = BulkSqe {
        dir: if input.decrypt {
            BulkDir::Decrypt
        } else {
            BulkDir::Encrypt
        },
        cid: 0,
        session_id: input.session_id,
        short_app_id: input.short_app_id,
        src_len: input.source.len() as u32,
        src_addr: 0,
        dst_len: u32::from(input.destination_len),
        dst_addr: 0,
        params,
    };

    // The server re-homes buffer addresses before dispatching to firmware.
    // Reuse the connection: per-input connects exhaust ephemeral ports in TIME_WAIT.
    thread_local! {
        static STREAM: RefCell<TcpStream> = {
            static ENDPOINT: OnceLock<std::net::SocketAddr> = OnceLock::new();
            let endpoint = ENDPOINT.get_or_init(|| {
                ddi_sock_server::spawn_loopback().expect("start isolated firmware server")
            });
            let stream = TcpStream::connect(endpoint).expect("connect to firmware server");
            stream
                .set_read_timeout(Some(Duration::from_secs(35)))
                .expect("set response timeout");
            RefCell::new(stream)
        };
    }
    STREAM.with_borrow_mut(|stream| {
        Request {
            sqe: sqe.encode().to_vec(),
            payload: input.source,
            oob_items: Vec::new(),
            tail: Vec::new(),
        }
        .write_to(stream)
        .expect("submit bulk request");
        let _ = Response::read_from(stream).expect("firmware must return a response");
    });
});
