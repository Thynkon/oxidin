use constant_time_eq::constant_time_eq;
use curve25519_dalek::MontgomeryPoint;

use crate::{
    constants::{DHLEN, EMPTY_HASH, EMPTY_KEY, HASHLEN, MAX_NONCE},
    errors::NoiseError,
};

#[derive(Clone)]
pub(crate) struct Hash {
    h: [u8; HASHLEN],
}

impl Hash {
    pub(crate) fn from_bytes(hash: [u8; HASHLEN]) -> Self {
        Self { h: hash }
    }

    pub(crate) fn as_bytes(&self) -> [u8; DHLEN] {
        self.h
    }

    pub(crate) fn new() -> Self {
        Self::from_bytes(EMPTY_HASH)
    }
}

#[derive(Clone)]
pub(crate) struct Key {
    k: [u8; DHLEN],
}

impl Key {
    pub(crate) fn from_bytes(key: [u8; DHLEN]) -> Self {
        Self { k: key }
    }

    pub(crate) fn as_bytes(&self) -> [u8; DHLEN] {
        self.k
    }

    pub(crate) fn new() -> Self {
        Self::from_bytes(EMPTY_KEY)
    }

    pub fn is_empty(&self) -> bool {
        constant_time_eq(&self.k[..], &EMPTY_KEY)
    }
}

#[derive(Clone)]
pub(crate) struct PrivateKey {
    k: [u8; DHLEN],
}

impl PrivateKey {
    // TODO: fetch secret key from point
    pub(crate) fn from_bytes(key: [u8; DHLEN]) -> Self {
        Self { k: key }
    }

    pub(crate) fn as_bytes(&self) -> [u8; DHLEN] {
        self.k
    }

    pub(crate) fn new() -> Self {
        Self::from_bytes(EMPTY_KEY)
    }

    pub(crate) fn is_empty(&self) -> bool {
        constant_time_eq(&self.k[..], &EMPTY_KEY)
    }

    pub fn derive_public_key(&self) -> PublicKey {
        // TODO: check if key is empty
        let point = MontgomeryPoint::mul_base_clamped(self.as_bytes());
        let public_key = PublicKey::from_bytes(point.to_bytes());

        public_key
    }

    pub fn empty() -> Self {
        Self { k: EMPTY_KEY }
    }
}

#[derive(Clone)]
pub(crate) struct PublicKey {
    k: [u8; DHLEN],
}

impl PublicKey {
    pub fn empty() -> Self {
        Self { k: EMPTY_KEY }
    }

    pub(crate) fn from_bytes(key: [u8; DHLEN]) -> Self {
        Self { k: key }
    }

    pub(crate) fn as_bytes(&self) -> [u8; DHLEN] {
        self.k
    }

    pub(crate) fn new() -> Self {
        Self::from_bytes(EMPTY_KEY)
    }

    pub(crate) fn from_private_key(private_key: &PrivateKey) -> Self {
        private_key.derive_public_key()
    }
}

#[derive(Copy, Clone)]
pub(crate) struct Nonce {
    n: u64,
}
impl Nonce {
    pub(crate) fn new() -> Self {
        Self { n: 0_u64 }
    }
    pub(crate) fn increment(&mut self) {
        self.n += 1;
    }

    pub(crate) fn value(&self) -> u64 {
        self.n
    }

    pub(crate) fn max_value() -> Nonce {
        Self { n: MAX_NONCE }
    }

    // TODO: implement
    /*
    pub(crate) fn get_value(self) -> Result<u64, NoiseError> {
        if self.n == MAX_NONCE {
            return Err(NoiseError::ExhaustedNonceError);
        }
        Ok(self.n)
    }
    */
}

pub fn chacha_nonce(n: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&n.to_le_bytes());
    nonce
}

pub struct Keypair {
    private_key: PrivateKey,
    public_key: PublicKey,
}

impl Keypair {
    // TODO:
    pub fn clear(&mut self) {
        //self.private_key.clear();
        //        self.public_key.clear();
    }

    /// Instanciates a `Keypair` where the `PrivateKey` and `PublicKey` fields are filled with 0 bytes.
    // TODO:
    pub fn new_empty() -> Self {
        Self {
            private_key: PrivateKey::empty(),
            public_key: PublicKey::empty(),
        }
    }

    /// Instanciates a `Keypair` by generating a `PrivateKey` from random bytes, then deriving the corresponding `PublicKey`
    // TODO:
    pub fn default() -> Self {
        todo!()
    }

    // TODO:
    pub(crate) fn dh(&self, public_key: &[u8; DHLEN]) -> [u8; DHLEN] {
        todo!()
    }

    /// Checks if the `PrivateKey` field of a `Keypair` is empty and returns either `true` or `false` accordingly.
    pub fn is_empty(&self) -> bool {
        self.private_key.is_empty()
    }

    fn from_key(k: &PrivateKey) -> Result<Self, NoiseError> {
        let public_key: PublicKey = k.derive_public_key();
        Ok(Self {
            private_key: k.clone(),
            public_key,
        })
    }

    /// Derives a `PublicKey` from a `PrivateKey`.
    /// Returns a `Ok(Keypair)` containing the previous two values and `Err(NoiseError)` otherwise.
    pub fn from_private_key(k: PrivateKey) -> Result<Self, NoiseError> {
        Self::from_key(&k)
    }

    /// Returns the `PublicKey` value from the `Keypair`
    pub fn get_public_key(&self) -> PublicKey {
        self.public_key.clone()
    }
}
