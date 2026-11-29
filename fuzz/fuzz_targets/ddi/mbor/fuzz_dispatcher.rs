// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![no_main]

#[path = "../../common.rs"]
mod common;
use std::cell::RefCell;
use std::net::TcpStream;
use std::sync::OnceLock;
use std::time::Duration;

use arbitrary::Arbitrary;
use libfuzzer_sys::Corpus;
use libfuzzer_sys::fuzz_target;
use tsra_ddi_mbor_types::DdiReqHdr;
use tsra_ddi_mbor_types::SessionInfoRequest;
use tsra_ddi_sock_proto::Request;
use tsra_ddi_sock_proto::Response;
use tsra_ddi_sock_proto::cmd::CmdDword;
use tsra_ddi_sock_proto::cmd::OP_MBOR;
use tsra_ddi_sock_proto::cmd::SessionFlags;
use tsra_ddi_sock_proto::cmd::SqeBuilder;

use crate::common::get_rand_ddi_request;

/// A struct containing several fields to adjust the manner in which this fuzz
/// target executes.
#[derive(Debug, Arbitrary, Clone)]
struct FuzzInput {
    /// Randomized session info data to pass into `Dispatcher::dispatch()`.
    session_info_request: SessionInfoRequest,

    /// Random bytes that are passed into `Dispatcher::dispatch()` if
    /// `use_rand_data` is set to `true`.
    rand_data: Vec<u8>,

    /// If set to `true`, the fuzzing target will feed `rand_data` directly into
    /// `Dispatcher::dispatch()`. If set to `false`, the below fields will be
    /// used to construct a valid, random header and DDI request object that is
    /// fed into `Dispatcher::dispatch()`.
    use_rand_data: bool,

    /// A seed with which a random DDI request object will be generated.
    ///
    /// If `use_rand_data` is set to `false`, this will instead be used to
    /// generate a valid, but random, DDI request object to pass into
    /// `decode_hdr()`. By using an actual DDI requets object instead of a fully
    /// random buffer (`rand_data`), we make it easier for the fuzzer to explore
    /// the "valid header" execution space, which could allow the fuzzer to
    /// discover more dbehavior deeper within the API/DDI code.
    ///
    /// This also allows us to fuzz MBOR encoding, since we'll be encoding a
    /// randomly-generated header & request object before passing it to
    /// `decode_hdr()`.
    request_seed: u64,

    /// A DDI request header, to be used along with `request_seed`.
    request_header: DdiReqHdr,
}

fuzz_target!(|input: FuzzInput| -> Corpus {
    let data = if input.use_rand_data {
        input.rand_data
    } else {
        let Ok(data) = get_rand_ddi_request(input.request_header, input.request_seed) else {
            return Corpus::Keep;
        };
        data
    };
    if data.len() > tsra_ddi_sock_proto::MAX_DMA_BUFFER as usize {
        return Corpus::Keep;
    }

    // The former simulator dispatcher is now reached at the firmware SQE boundary.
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
    let session = input.session_info_request;
    let sqe = SqeBuilder::new()
        .cmd(CmdDword::new().with_op(OP_MBOR))
        .buf_lens(data.len() as u32, 0x1000)
        .session_flags(
            SessionFlags::new()
                .with_ctrl(session.session_control_kind.into())
                .with_id_valid(session.session_id.is_some()),
        )
        .session_id(session.session_id.unwrap_or_default())
        .build();
    STREAM.with_borrow_mut(|stream| {
        Request {
            sqe: sqe.to_vec(),
            payload: data,
            oob_items: Vec::new(),
            tail: Vec::new(),
        }
        .write_to(stream)
        .expect("submit firmware request");
        let response = Response::read_from(stream).expect("firmware must return a response");
        // TRANSPORT_HSM_ERROR in ddi/sock/server/src/lib.rs.
        assert_ne!(response.status, 2, "firmware execution failed");
    });
    Corpus::Keep
});
