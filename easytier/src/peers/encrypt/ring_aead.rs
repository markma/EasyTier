use rand::RngCore;
use ring::aead::{Aad, LessSafeKey, Nonce};
use zerocopy::{AsBytes, FromBytes};

use crate::tunnel::packet_def::{AesGcmTail, ZCPacket, AES_GCM_ENCRYPTION_RESERVED};

use super::Error;

/// Shared decrypt for ring-based AEAD ciphers (AES-GCM, ChaCha20-Poly1305).
///
/// Both algorithms use the same 28-byte tail format (`AesGcmTail`: 16-byte tag + 12-byte nonce).
pub(super) fn ring_aead_decrypt(
    key: &LessSafeKey,
    zc_packet: &mut ZCPacket,
) -> Result<(), Error> {
    let pm_header = zc_packet.peer_manager_header().unwrap();
    if !pm_header.is_encrypted() {
        return Ok(());
    }

    let payload_len = zc_packet.payload().len();
    if payload_len < AES_GCM_ENCRYPTION_RESERVED {
        return Err(Error::PacketTooShort(payload_len));
    }

    let text_and_tag_len = payload_len - AES_GCM_ENCRYPTION_RESERVED + 16;

    let tail = AesGcmTail::ref_from_suffix(zc_packet.payload()).unwrap();
    let nonce = Nonce::assume_unique_for_key(tail.nonce);

    let rs = key.open_in_place(
        nonce,
        Aad::empty(),
        &mut zc_packet.mut_payload()[..text_and_tag_len],
    );
    if rs.is_err() {
        return Err(Error::DecryptionFailed);
    }

    let pm_header = zc_packet.mut_peer_manager_header().unwrap();
    pm_header.set_encrypted(false);
    let old_len = zc_packet.buf_len();
    zc_packet
        .mut_inner()
        .truncate(old_len - AES_GCM_ENCRYPTION_RESERVED);
    Ok(())
}

/// Shared encrypt for ring-based AEAD ciphers (AES-GCM, ChaCha20-Poly1305).
pub(super) fn ring_aead_encrypt(
    key: &LessSafeKey,
    zc_packet: &mut ZCPacket,
    nonce: Option<&[u8]>,
) -> Result<(), Error> {
    let pm_header = zc_packet.peer_manager_header().unwrap();
    if pm_header.is_encrypted() {
        tracing::warn!(?zc_packet, "packet is already encrypted");
        return Ok(());
    }

    let mut tail = AesGcmTail::default();
    if let Some(nonce) = nonce {
        if nonce.len() != tail.nonce.len() {
            return Err(Error::EncryptionFailed);
        }
        tail.nonce.copy_from_slice(nonce);
    } else {
        rand::thread_rng().fill_bytes(&mut tail.nonce);
    }
    let nonce = Nonce::assume_unique_for_key(tail.nonce);

    let rs = key.seal_in_place_separate_tag(nonce, Aad::empty(), zc_packet.mut_payload());

    match rs {
        Ok(tag) => {
            tail.tag.copy_from_slice(tag.as_ref());
            let pm_header = zc_packet.mut_peer_manager_header().unwrap();
            pm_header.set_encrypted(true);
            zc_packet.mut_inner().extend_from_slice(tail.as_bytes());
            Ok(())
        }
        Err(_) => Err(Error::EncryptionFailed),
    }
}
