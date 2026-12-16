pub mod crypto {
    use rand::{TryRng, rngs::SysRng};

    use crate::{
        constants::{DHLEN, KEYLEN},
        errors::NoiseError,
        types::{Keypair, PrivateKey, PublicKey},
    };

    fn generate_private_key() -> Result<PrivateKey, NoiseError> {
        let mut rng = SysRng;

        let mut bytes = [0_u8; KEYLEN];
        rng.try_fill_bytes(&mut bytes)
            .map_err(|_| NoiseError::RngError)?;

        let private_key = PrivateKey::from_bytes(bytes);

        Ok(private_key)
    }

    pub fn generate_keypair() -> Result<Keypair, NoiseError> {
        let private_key = self::generate_private_key()?;
        Keypair::from_private_key(private_key)
    }

    pub fn dh(kp: &Keypair, public_key: &PublicKey) -> [u8; DHLEN] {
        todo!()
    }
}

pub mod cipher {
    use chacha20poly1305::{
        ChaCha20Poly1305, KeyInit,
        aead::{Aead, Payload},
    };

    use crate::{
        constants::{EMPTY_KEY, ZEROLEN},
        errors::NoiseError,
        types::{Key, Nonce, chacha_nonce},
    };

    pub fn encrypt(
        key: &Key,
        nonce: Nonce,
        ad: &[u8],
        plaintext: &[u8],
        output: &mut [u8],
    ) -> Result<usize, NoiseError> {
        let cipher = ChaCha20Poly1305::new(&key.as_bytes().into());

        // adapt nonce size according to chosen cipher
        // for now, only chachapoly is supported
        let nonce = chacha_nonce(nonce.value());
        let ciphertext = cipher
            .encrypt(
                (&nonce).into(),
                Payload {
                    msg: plaintext,
                    aad: ad,
                },
            )
            .map_err(|_| NoiseError::EncryptionError)?;

        if output.len() < ciphertext.len() {
            return Err(NoiseError::BufferTooSmall);
        }
        output[..ciphertext.len()].copy_from_slice(&ciphertext);

        Ok(ciphertext.len())
    }

    pub fn decrypt(
        key: Key,
        nonce: Nonce,
        ad: &[u8],
        ciphertext: &[u8],
        output: &mut [u8],
    ) -> Result<usize, NoiseError> {
        let cipher = ChaCha20Poly1305::new(&key.as_bytes().into());

        // adapt nonce size according to chosen cipher
        // for now, only chachapoly is supported
        let nonce = chacha_nonce(nonce.value());
        let plaintext = cipher
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: &ciphertext,
                    aad: ad,
                },
            )
            .map_err(|_| NoiseError::EncryptionError)?;

        if output.len() < plaintext.len() {
            return Err(NoiseError::BufferTooSmall);
        }
        output[..plaintext.len()].copy_from_slice(&plaintext);

        Ok(plaintext.len())
    }

    pub(crate) fn rekey(key: &Key) -> Key {
        let mut new_key = EMPTY_KEY;
        let zeros = [0u8; 16];
        // TODO: improve error handling
        self::encrypt(key, Nonce::max_value(), &ZEROLEN, &zeros, &mut new_key).unwrap();

        Key::from_bytes(new_key)
        // TODO: zeroize new_key
    }
}

pub mod hash {
    use blake2::{Blake2b256, Digest};
    use hmac::{KeyInit, Mac, SimpleHmac};

    use crate::constants::HASHLEN;

    type HmacBlake2b256 = SimpleHmac<Blake2b256>;

    // only Blake2b256 is supported for now
    pub(crate) fn hash(data: &[u8]) -> [u8; HASHLEN] {
        let mut hasher = Blake2b256::new();
        hasher.update(data);

        let hash = hasher.finalize();
        hash.into()
    }

    pub(crate) fn hmac_hash(key: &[u8], data: &[u8], out: &mut [u8]) {
        let mut mac = HmacBlake2b256::new_from_slice(key).expect("HMAC can take key of any size");
        mac.update(data);

        out.copy_from_slice(&mac.finalize().into_bytes());
    }

    pub fn hkdf(
        chaining_key: &[u8],
        input_key_material: &[u8],
        num_outputs: usize,
        out1: &mut [u8],
        out2: &mut [u8],
        out3: &mut [u8],
    ) {
        let mut temp_key = [0_u8; HASHLEN];
        self::hmac_hash(chaining_key, input_key_material, &mut temp_key);

        self::hmac_hash(&temp_key, &[1_u8], out1);

        if num_outputs == 1 {
            return;
        }

        // output2 = HMAC(temp_key, output1 || 0x02)
        let mut input2 = [0_u8; HASHLEN + 1];
        input2[..HASHLEN].copy_from_slice(&out1);
        input2[HASHLEN] = 0x02;
        self::hmac_hash(&temp_key, &input2, out2);

        if num_outputs == 2 {
            return;
        }

        // output3 = HMAC-HASH(temp_key, output2 || byte(0x03)).
        let mut input3 = [0_u8; HASHLEN + 1];
        input3[..HASHLEN].copy_from_slice(&out2);
        input3[HASHLEN] = 0x03;
        self::hmac_hash(&temp_key, &input3, out3);
    }
}
