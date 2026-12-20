//! `Transaction::deserialize`: entry point for client-submitted transactions over REST
//! (`POST /tx`) and gRPC (`SubmitTransaction`).
#![no_main]

use blockchain::domain::model::Transaction;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(tx) = Transaction::deserialize(data) else {
        return;
    };
    let raw = tx
        .serialize()
        .expect("accepted transaction must re-serialize");
    let back = Transaction::deserialize(&raw).expect("re-serialized transaction must decode");
    assert_eq!(tx, back);
    // Hashing must never panic on any decodable transaction.
    let _ = tx.txid();
});
