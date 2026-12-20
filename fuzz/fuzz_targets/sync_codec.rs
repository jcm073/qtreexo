//! Unicast `/qtreexo/sync/1.0.0` inbound path: the real `SyncCodec` (u32 length prefix,
//! frame cap, zstd, postcard) for requests and responses, plus `unwrap_traced_sync_request`.
#![no_main]

use blockchain::adapters::p2p_network::{
    SyncCodec, SyncRequest, SyncResponse, unwrap_traced_sync_request,
};
use futures::executor::block_on;
use futures::io::Cursor;
use libfuzzer_sys::fuzz_target;
use libp2p::StreamProtocol;
use libp2p::request_response::Codec;

const PROTOCOL: StreamProtocol = StreamProtocol::new("/qtreexo/sync/1.0.0");

fn check_request(codec: &mut SyncCodec, req: SyncRequest) {
    for trace_propagation in [false, true] {
        if let Ok((inner, _ctx)) = unwrap_traced_sync_request(req.clone(), trace_propagation) {
            assert!(!matches!(inner, SyncRequest::Traced { .. }));
        }
    }
    // Roundtrip through the real codec framing.
    let mut out = Cursor::new(Vec::new());
    block_on(codec.write_request(&PROTOCOL, &mut out, req.clone())).expect("re-encode request");
    let back = block_on(codec.read_request(&PROTOCOL, &mut Cursor::new(out.into_inner())))
        .expect("decode re-encoded request");
    assert_eq!(
        postcard::to_allocvec(&req).expect("serialize"),
        postcard::to_allocvec(&back).expect("serialize")
    );
}

fn check_response(codec: &mut SyncCodec, resp: SyncResponse) {
    let mut out = Cursor::new(Vec::new());
    block_on(codec.write_response(&PROTOCOL, &mut out, resp.clone())).expect("re-encode response");
    let back = block_on(codec.read_response(&PROTOCOL, &mut Cursor::new(out.into_inner())))
        .expect("decode re-encoded response");
    assert_eq!(
        postcard::to_allocvec(&resp).expect("serialize"),
        postcard::to_allocvec(&back).expect("serialize")
    );
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let mut codec = SyncCodec::default();
    match mode % 4 {
        // Full framed stream bytes, as read from a libp2p substream.
        0 => {
            if let Ok(req) = block_on(codec.read_request(&PROTOCOL, &mut Cursor::new(rest))) {
                check_request(&mut codec, req);
            }
        }
        1 => {
            if let Ok(resp) = block_on(codec.read_response(&PROTOCOL, &mut Cursor::new(rest))) {
                check_response(&mut codec, resp);
            }
        }
        // Decompressed postcard layer directly (structure exploration).
        2 => {
            if let Ok(req) = postcard::from_bytes::<SyncRequest>(rest) {
                check_request(&mut codec, req);
            }
        }
        _ => {
            if let Ok(resp) = postcard::from_bytes::<SyncResponse>(rest) {
                check_response(&mut codec, resp);
            }
        }
    }
});
