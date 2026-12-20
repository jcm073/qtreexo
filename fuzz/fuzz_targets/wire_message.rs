//! Gossipsub inbound path: `decode_wire_message` (zstd, 4 MiB cap, postcard) followed by
//! `unwrap_traced_wire_message`, exactly as the swarm loop processes peer messages.
#![no_main]

use blockchain::adapters::p2p_network::{
    WireMessage, decode_wire_message, unwrap_traced_wire_message,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    // Even: full wire bytes (zstd frame). Odd: the decompressed postcard layer directly,
    // so the fuzzer can explore message structure without having to forge zstd frames.
    let decoded = if mode % 2 == 0 {
        decode_wire_message(rest).ok()
    } else {
        postcard::from_bytes::<WireMessage>(rest).ok()
    };
    let Some(msg) = decoded else {
        return;
    };

    // Anything accepted from a peer must re-encode, and re-encoding must be stable.
    let raw = postcard::to_allocvec(&msg).expect("accepted message must re-serialize");
    let again: WireMessage = postcard::from_bytes(&raw).expect("re-serialized message must decode");
    assert_eq!(raw, postcard::to_allocvec(&again).expect("re-serialize"));

    for trace_propagation in [false, true] {
        if let Ok((inner, _ctx)) = unwrap_traced_wire_message(msg.clone(), trace_propagation) {
            // At most one Traced layer may be stripped; nested envelopes must be rejected.
            assert!(!matches!(inner, WireMessage::Traced { .. }));
        }
    }
});
