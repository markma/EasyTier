use ring::aead::{self, LessSafeKey, UnboundKey};

use super::{ring_aead, Encryptor, Error};
use crate::tunnel::packet_def::{AesGcmTail, ZCPacket, AES_GCM_ENCRYPTION_RESERVED};

// ChaCha20-Poly1305 uses the same tail layout as AES-GCM (16-byte tag + 12-byte nonce).
pub type ChaCha20Poly1305Tail = AesGcmTail;
pub const CHACHA20_POLY1305_ENCRYPTION_RESERVED: usize = AES_GCM_ENCRYPTION_RESERVED;

pub struct RingChaCha20Cipher {
    cipher: LessSafeKey,
    key: [u8; 32],
}

impl Clone for RingChaCha20Cipher {
    fn clone(&self) -> Self {
        Self::new(self.key)
    }
}

impl RingChaCha20Cipher {
    pub fn new(key: [u8; 32]) -> Self {
        let unbound_key = UnboundKey::new(&aead::CHACHA20_POLY1305, &key).unwrap();
        let cipher = LessSafeKey::new(unbound_key);
        Self { cipher, key }
    }
}

impl Encryptor for RingChaCha20Cipher {
    fn decrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error> {
        ring_aead::ring_aead_decrypt(&self.cipher, zc_packet)
    }

    fn encrypt(&self, zc_packet: &mut ZCPacket) -> Result<(), Error> {
        self.encrypt_with_nonce(zc_packet, None)
    }

    fn encrypt_with_nonce(
        &self,
        zc_packet: &mut ZCPacket,
        nonce: Option<&[u8]>,
    ) -> Result<(), Error> {
        ring_aead::ring_aead_encrypt(&self.cipher, zc_packet, nonce)
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        peers::encrypt::{ring_chacha20::RingChaCha20Cipher, Encryptor},
        tunnel::packet_def::ZCPacket,
    };
    use zerocopy::FromBytes;

    use super::CHACHA20_POLY1305_ENCRYPTION_RESERVED;

    #[test]
    fn test_ring_chacha20_cipher() {
        let key = [0u8; 32];
        let cipher = RingChaCha20Cipher::new(key);
        let text = b"Hello, World! This is a test message for Ring ChaCha20-Poly1305.";
        let mut packet = ZCPacket::new_with_payload(text);
        packet.fill_peer_manager_hdr(0, 0, 0);

        cipher.encrypt(&mut packet).unwrap();
        assert_eq!(
            packet.payload().len(),
            text.len() + CHACHA20_POLY1305_ENCRYPTION_RESERVED
        );
        assert!(packet.peer_manager_header().unwrap().is_encrypted());

        cipher.decrypt(&mut packet).unwrap();
        assert_eq!(packet.payload(), text);
        assert!(!packet.peer_manager_header().unwrap().is_encrypted());
    }

    #[test]
    fn test_ring_chacha20_cipher_with_nonce() {
        let key = [9u8; 32];
        let cipher = RingChaCha20Cipher::new(key);
        let text = b"Hello";
        let nonce = [5u8; 12];

        let mut packet1 = ZCPacket::new_with_payload(text);
        packet1.fill_peer_manager_hdr(0, 0, 0);
        cipher
            .encrypt_with_nonce(&mut packet1, Some(&nonce))
            .unwrap();

        let mut packet2 = ZCPacket::new_with_payload(text);
        packet2.fill_peer_manager_hdr(0, 0, 0);
        cipher
            .encrypt_with_nonce(&mut packet2, Some(&nonce))
            .unwrap();

        assert_eq!(packet1.payload(), packet2.payload());

        let tail = super::ChaCha20Poly1305Tail::ref_from_suffix(packet1.payload()).unwrap();
        assert_eq!(tail.nonce, nonce);

        cipher.decrypt(&mut packet1).unwrap();
        assert_eq!(packet1.payload(), text);
        assert!(!packet1.peer_manager_header().unwrap().is_encrypted());
    }
}
