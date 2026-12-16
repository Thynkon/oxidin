use crate::primitives::cipher;
use crate::types::chacha_nonce;
use crate::{
    errors::NoiseError,
    types::{Hash, Key, Keypair, Nonce, PublicKey},
};

pub(crate) struct CipherState {
    k: Key,
    n: Nonce,
}

impl CipherState {
    pub fn initialize_key(&mut self, k: Key) {
        self.k = k;
        self.n = Nonce::new();
    }

    pub fn has_key(&self) -> bool {
        !self.k.is_empty()
    }

    pub fn set_nonce(&mut self, n: Nonce) {
        self.n = n;
    }

    pub fn encrypt_with_ad(
        &mut self,
        ad: &[u8],
        pt: &[u8],
        out: &mut [u8],
    ) -> Result<usize, NoiseError> {
        if !self.has_key() {
            return Err(NoiseError::EmptyKeyError);
        }

        todo!();

        self.n.increment();

        Ok(0)
    }

    pub fn decrypt_with_ad(
        &self,
        ad: &[u8],
        ct: &[u8],
        out: &mut [u8],
    ) -> Result<usize, NoiseError> {
        if !self.has_key() {
            return Err(NoiseError::EmptyKeyError);
        }

        todo!();

        //DECRYPT(k, n++, ad, ciphertext)

        self.n.increment();

        Ok(0)
    }

    pub fn rekey(&mut self) {
        //self.k = REKEY(self.k);
        self.k = cipher::rekey(&self.k);
    }
}

pub struct SymmetricState {
    cs: CipherState,
    ck: Hash,
    h: Hash,
}

impl SymmetricState {
    pub(crate) fn clear(&mut self) {
        todo!();
    }

    pub(crate) fn initialize_symmetric(protocol_name: &[u8]) -> Self {
        todo!()
    }
}

pub struct HandshakeState {
    ss: SymmetricState,
    s: Keypair,
    e: Keypair,
    rs: PublicKey,
    re: PublicKey,
    // TODO:
    //psk: Psk,
}

impl HandshakeState {
    pub(crate) fn clear(&mut self) {
        todo!()
    }

    // pub(crate) fn initialize_initiator(prologue: &[u8], s: Keypair, psk: Psk) -> HandshakeState {
    pub(crate) fn initialize_initiator(prologue: &[u8], s: Keypair) -> HandshakeState {
        let protocol_name = b"Noise_XX_25519_ChaChaPoly_BLAKE2s";
        todo!()
    }

    pub(crate) fn initialize_responder(prologue: &[u8], s: Keypair) -> HandshakeState {
        let protocol_name = b"Noise_XX_25519_ChaChaPoly_BLAKE2s";
        todo!()
        /*
                let mut ss: SymmetricState = SymmetricState::initialize_symmetric(&protocol_name[..]);
                ss.mix_hash(prologue);
                let rs = PublicKey::empty();
                HandshakeState{ss, s, e: Keypair::new_empty(), rs, re: PublicKey::empty(), psk}
        */
    }
}
