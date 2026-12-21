//! libp2p identity signatures for committee possession proofs (`rotation::PossessionProof`).

use crate::domain::rotation::PeerSignatureVerifier;
use libp2p::PeerId;
use libp2p::identity::{Keypair, PublicKey};

/// Verifies that a protobuf-encoded libp2p public key belongs to a PeerId and signed a message.
#[derive(Clone, Copy, Debug, Default)]
pub struct Libp2pPeerVerifier;

impl PeerSignatureVerifier for Libp2pPeerVerifier {
    fn verify(&self, peer_id: &[u8], public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let Ok(expected) = PeerId::from_bytes(peer_id) else {
            return false;
        };
        let Ok(key) = PublicKey::try_decode_protobuf(public_key) else {
            return false;
        };
        key.to_peer_id() == expected && key.verify(message, signature)
    }
}

/// Signs `message` with a libp2p identity: returns `(protobuf public key, signature)`.
pub fn sign_with_peer_identity(
    keypair: &Keypair,
    message: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), libp2p::identity::SigningError> {
    Ok((keypair.public().encode_protobuf(), keypair.sign(message)?))
}
