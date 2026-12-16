use hex::FromHexError;

#[derive(Debug)]
pub enum NoiseError {
    RngError,
    BufferTooSmall,
    DecryptionError,
    EncryptionError,
    UnsupportedMessageLengthError,
    ExhaustedNonceError,
    InvalidKeyError,
    InvalidPublicKeyError,
    EmptyKeyError,
    InvalidInputError,
    DerivePublicKeyFromEmptyKeyError,
    Hex(FromHexError),
    MissingnsError,
    MissingneError,
    MissingHsMacError,
    MissingrsError,
    MissingreError,
}

impl std::fmt::Display for NoiseError {
    #[inline]
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match *self {
            NoiseError::RngError => write!(f, "Rng failed to generate random bytes"),
            NoiseError::BufferTooSmall => write!(f, "Buffer too small."),
            NoiseError::DecryptionError => write!(f, "Unsuccesful decryption."),
            NoiseError::EncryptionError => write!(f, "Unsuccesful encryption."),
            NoiseError::UnsupportedMessageLengthError => write!(f, "Unsupported Message Length."),
            NoiseError::ExhaustedNonceError => write!(
                f,
                "Reached maximum number of messages that can be sent for this session."
            ),
            NoiseError::DerivePublicKeyFromEmptyKeyError => {
                write!(f, "Unable to derive PublicKey.")
            }
            NoiseError::InvalidKeyError => write!(f, "Invalid Key."),
            NoiseError::InvalidPublicKeyError => write!(f, "Invalid Public Key."),
            NoiseError::EmptyKeyError => write!(f, "Empty Key."),
            NoiseError::InvalidInputError => write!(f, "Invalid input length."),
            NoiseError::MissingnsError => write!(f, "Invalid message length."),
            NoiseError::MissingHsMacError => write!(f, "Invalid message length."),
            NoiseError::MissingneError => write!(f, "Invalid message length."),
            NoiseError::MissingrsError => write!(f, "Invalid message length."),
            NoiseError::MissingreError => write!(f, "Invalid message length."),
            NoiseError::Hex(ref e) => e.fmt(f),
        }
    }
}
