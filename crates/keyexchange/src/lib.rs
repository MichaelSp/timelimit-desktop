//! Reusable primitives for the existing TimeLimit Curve25519 key protocol.
//!
//! This crate does not perform network, persistence, or inventory lifecycle
//! work. XEdDSA uses the same X25519 key material as the Android implementation.

use aes::{
    cipher::{BlockDecrypt, BlockEncrypt, KeyInit},
    Aes128,
};
use rand::RngExt;
use x25519_dalek::{PublicKey as MontgomeryPublicKey, StaticSecret};
use xeddsa::{
    xed25519::{PrivateKey as XEdPrivateKey, PublicKey as XEdPublicKey},
    Sign, Verify,
};
use zeroize::{Zeroize, Zeroizing};

const PUBLIC_KEY_SIZE: usize = 32;
const SIGNATURE_SIZE: usize = 64;
const INVENTORY_KEY_SIZE: usize = 16;
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidLength,
    InvalidSequence,
    UnusablePublicKey,
    InvalidSignature,
    InvalidRequest,
}

/// Durable local credentials for one desktop enrollment. This type is opaque
/// to callers and zeroizes its key bytes when dropped.
pub struct EnrollmentSecrets {
    signing_private_key: Zeroizing<[u8; PUBLIC_KEY_SIZE]>,
    inventory_key: Zeroizing<[u8; INVENTORY_KEY_SIZE]>,
}

impl EnrollmentSecrets {
    pub fn generate() -> Self {
        let signing = KeyPair::generate();
        let private = Zeroizing::new(signing.secret.to_bytes());
        let inventory: Zeroizing<[u8; INVENTORY_KEY_SIZE]> = Zeroizing::new(rand::rng().random());
        Self {
            signing_private_key: private,
            inventory_key: inventory,
        }
    }

    /// Strict fixed-width encoding for inclusion in the native keyring envelope.
    pub fn encode(&self) -> Zeroizing<[u8; 48]> {
        let mut encoded = Zeroizing::new([0u8; 48]);
        encoded[..32].copy_from_slice(&self.signing_private_key[..]);
        encoded[32..].copy_from_slice(&self.inventory_key[..]);
        encoded
    }

    pub fn decode(encoded: &[u8]) -> Result<Self, Error> {
        let bytes: Zeroizing<[u8; 48]> =
            Zeroizing::new(encoded.try_into().map_err(|_| Error::InvalidLength)?);
        let signing_private_key =
            Zeroizing::new(bytes[..32].try_into().map_err(|_| Error::InvalidLength)?);
        let inventory_key =
            Zeroizing::new(bytes[32..].try_into().map_err(|_| Error::InvalidLength)?);
        Ok(Self {
            signing_private_key,
            inventory_key,
        })
    }

    pub fn signing_public_key(&self) -> [u8; PUBLIC_KEY_SIZE] {
        KeyPair::from_private_bytes(&self.signing_private_key[..])
            .expect("fixed-width signing key")
            .public_key()
    }

    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_SIZE] {
        KeyPair::from_private_bytes(&self.signing_private_key[..])
            .expect("fixed-width signing key")
            .sign(message)
    }

    pub fn inventory_key(&self) -> Zeroizing<[u8; INVENTORY_KEY_SIZE]> {
        Zeroizing::new(*self.inventory_key)
    }
}

/// One bounded type-3 request received from the authenticated server `krq` list.
pub struct Type3KeyRequest<'a> {
    pub server_sequence_number: u64,
    pub sender_sequence_number: i64,
    pub device_id: Option<&'a str>,
    pub category_id: Option<&'a str>,
    pub data_type: i32,
    pub temp_key: &'a [u8],
    pub signature: &'a [u8],
}

/// Public fields for the server `REPLY_TO_KEY_REQUEST` action.
pub struct Type3KeyResponse {
    pub request_server_sequence_number: u64,
    pub temp_key: [u8; PUBLIC_KEY_SIZE],
    pub encrypted_key: [u8; INVENTORY_KEY_SIZE],
    pub signature: [u8; SIGNATURE_SIZE],
}

/// Authenticate and answer one targeted format-3 inventory-key request using
/// Android-compatible XEdDSA/X25519/AES serialization and key wrapping.
///
/// The caller must obtain `sender_signing_public_key` from an authenticated
/// server device record bound to the request's sender ID. This verifies device
/// possession, not that the sender has a parent/administrator role.
pub fn respond_to_type3_request(
    secrets: &EnrollmentSecrets,
    enrolled_device_id: &str,
    sender_signing_public_key: &[u8],
    request: Type3KeyRequest<'_>,
) -> Result<Type3KeyResponse, Error> {
    if request.data_type != 3 {
        return Err(Error::InvalidRequest);
    }
    respond_to_inventory_request(
        secrets,
        enrolled_device_id,
        sender_signing_public_key,
        request,
        &secrets.inventory_key(),
    )
}

/// Android installed-app base and diff requests use distinct container keys.
pub fn respond_to_android_request(
    secrets: &EnrollmentSecrets,
    enrolled_device_id: &str,
    sender_signing_public_key: &[u8],
    request: Type3KeyRequest<'_>,
    key: &[u8; 16],
) -> Result<Type3KeyResponse, Error> {
    if !matches!(request.data_type, 1 | 2) {
        return Err(Error::InvalidRequest);
    }
    respond_to_inventory_request(
        secrets,
        enrolled_device_id,
        sender_signing_public_key,
        request,
        key,
    )
}

fn respond_to_inventory_request(
    secrets: &EnrollmentSecrets,
    enrolled_device_id: &str,
    sender_signing_public_key: &[u8],
    request: Type3KeyRequest<'_>,
    inventory_key: &[u8; 16],
) -> Result<Type3KeyResponse, Error> {
    if request.server_sequence_number > MAX_SAFE_INTEGER
        || request.sender_sequence_number < 0
        || request.sender_sequence_number as u64 > MAX_SAFE_INTEGER
    {
        return Err(Error::InvalidSequence);
    }
    if request.device_id != Some(enrolled_device_id) || request.category_id.is_some() {
        return Err(Error::InvalidRequest);
    }
    let signed_request = authenticate_type3_request(sender_signing_public_key, &request)?;
    let ephemeral = KeyPair::generate();
    let shared_secret = ephemeral.agree(request.temp_key)?;
    let encrypted_key = wrap_inventory_key(&shared_secret[..], &inventory_key[..])?;
    let responder_temp_key = ephemeral.public_key();
    let response_signed_data = KeyResponseSignedData {
        request: &signed_request,
        requester_signing_public_key: sender_signing_public_key,
        responder_temp_key: &responder_temp_key,
        encrypted_key: &encrypted_key,
    }
    .serialize()?;
    Ok(Type3KeyResponse {
        request_server_sequence_number: request.server_sequence_number,
        temp_key: responder_temp_key,
        encrypted_key,
        signature: secrets.sign(&response_signed_data),
    })
}

/// Verify a request signature without deciding whether the requested target or
/// type is supported. This lets callers safely consume authenticated rejects.
pub fn authenticate_type3_request(
    sender_signing_public_key: &[u8],
    request: &Type3KeyRequest<'_>,
) -> Result<Vec<u8>, Error> {
    if request.server_sequence_number > MAX_SAFE_INTEGER
        || request.sender_sequence_number < 0
        || request.sender_sequence_number as u64 > MAX_SAFE_INTEGER
    {
        return Err(Error::InvalidSequence);
    }
    let signed_request = KeyRequestSignedData {
        device_sequence_number: request.sender_sequence_number,
        device_id: request.device_id,
        category_id: request.category_id,
        data_type: request.data_type,
        temp_key: request.temp_key,
    }
    .serialize()?;
    verify(
        sender_signing_public_key,
        &signed_request,
        request.signature,
    )?;
    Ok(signed_request)
}

/// The exact Android `KeyRequestSignedData` fields.
pub struct KeyRequestSignedData<'a> {
    pub device_sequence_number: i64,
    pub device_id: Option<&'a str>,
    pub category_id: Option<&'a str>,
    pub data_type: i32,
    pub temp_key: &'a [u8],
}

impl KeyRequestSignedData<'_> {
    /// Mirrors Android's `Buffer` encoding, including its extra device-ID
    /// presence byte when the device ID is non-null.
    pub fn serialize(&self) -> Result<Vec<u8>, Error> {
        if self.device_sequence_number < 0 {
            return Err(Error::InvalidSequence);
        }
        if self.temp_key.len() != PUBLIC_KEY_SIZE {
            return Err(Error::InvalidLength);
        }

        let mut output = Vec::new();
        write_string(&mut output, "KeyRequestSignedData")?;
        output.extend_from_slice(&self.device_sequence_number.to_be_bytes());
        output.push(u8::from(self.device_id.is_some()));
        write_optional_string(&mut output, self.device_id)?;
        write_optional_string(&mut output, self.category_id)?;
        output.extend_from_slice(&self.data_type.to_be_bytes());
        output.extend_from_slice(self.temp_key);
        Ok(output)
    }
}

/// The exact Android `KeyResponseSignedData` fields.
pub struct KeyResponseSignedData<'a> {
    pub request: &'a [u8],
    pub requester_signing_public_key: &'a [u8],
    pub responder_temp_key: &'a [u8],
    pub encrypted_key: &'a [u8],
}

impl KeyResponseSignedData<'_> {
    pub fn serialize(&self) -> Result<Vec<u8>, Error> {
        if self.requester_signing_public_key.len() != PUBLIC_KEY_SIZE
            || self.responder_temp_key.len() != PUBLIC_KEY_SIZE
            || self.encrypted_key.len() != INVENTORY_KEY_SIZE
        {
            return Err(Error::InvalidLength);
        }

        let mut output = Vec::new();
        write_string(&mut output, "KeyResponseSignedData")?;
        write_bytes(&mut output, self.requester_signing_public_key)?;
        write_bytes(&mut output, self.responder_temp_key)?;
        write_bytes(&mut output, self.encrypted_key)?;
        output.extend_from_slice(self.request);
        Ok(output)
    }
}

fn write_optional_string(output: &mut Vec<u8>, value: Option<&str>) -> Result<(), Error> {
    match value {
        Some(value) => {
            output.push(1);
            write_string(output, value)
        }
        None => {
            output.push(0);
            Ok(())
        }
    }
}

fn write_string(output: &mut Vec<u8>, value: &str) -> Result<(), Error> {
    write_bytes(output, value.as_bytes())
}

fn write_bytes(output: &mut Vec<u8>, value: &[u8]) -> Result<(), Error> {
    let length = i32::try_from(value.len()).map_err(|_| Error::InvalidLength)?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(value);
    Ok(())
}

/// X25519 key pair. The private key is held by `StaticSecret`, which zeroizes
/// its storage on drop; this type intentionally has no `Debug` or `Clone`.
pub struct KeyPair {
    secret: StaticSecret,
    public: MontgomeryPublicKey,
}

impl KeyPair {
    pub fn generate() -> Self {
        let private_bytes: Zeroizing<[u8; PUBLIC_KEY_SIZE]> = Zeroizing::new(rand::rng().random());
        Self::from_private_bytes(&private_bytes[..]).expect("generated key has a fixed length")
    }

    pub fn from_private_bytes(private_bytes: &[u8]) -> Result<Self, Error> {
        let bytes: Zeroizing<[u8; PUBLIC_KEY_SIZE]> =
            Zeroizing::new(private_bytes.try_into().map_err(|_| Error::InvalidLength)?);
        let secret = StaticSecret::from(*bytes);
        let public = MontgomeryPublicKey::from(&secret);
        Ok(Self { secret, public })
    }

    pub fn public_key(&self) -> [u8; PUBLIC_KEY_SIZE] {
        self.public.to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_SIZE] {
        let mut bytes = self.secret.to_bytes();
        let signing_key = XEdPrivateKey::from(&bytes);
        bytes.zeroize();
        signing_key.sign(message, rand::rng())
    }

    pub fn agree(&self, peer_public_key: &[u8]) -> Result<Zeroizing<[u8; PUBLIC_KEY_SIZE]>, Error> {
        let bytes: [u8; PUBLIC_KEY_SIZE] = peer_public_key
            .try_into()
            .map_err(|_| Error::InvalidLength)?;
        let peer = MontgomeryPublicKey::from(bytes);
        let shared = self.secret.diffie_hellman(&peer);
        if !shared.was_contributory() {
            return Err(Error::UnusablePublicKey);
        }
        Ok(Zeroizing::new(shared.to_bytes()))
    }
}

/// Verify an XEdDSA signature using a 32-byte Montgomery/X25519 public key.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    let public_bytes: [u8; PUBLIC_KEY_SIZE] =
        public_key.try_into().map_err(|_| Error::InvalidLength)?;
    let signature_bytes: [u8; SIGNATURE_SIZE] =
        signature.try_into().map_err(|_| Error::InvalidLength)?;
    let x_public = MontgomeryPublicKey::from(public_bytes);
    // XEdDSA point conversion can map a low-order Montgomery key to a
    // degenerate Edwards point. Reject non-contributory keys first.
    let contributory_check = StaticSecret::from([0x42; PUBLIC_KEY_SIZE]);
    if !contributory_check
        .diffie_hellman(&x_public)
        .was_contributory()
    {
        return Err(Error::UnusablePublicKey);
    }
    let verifier = XEdPublicKey::from(&x_public);
    verifier
        .verify(message, &signature_bytes)
        .map_err(|error| match error {
            xeddsa::xeddsa::Error::UnusablePublicKey => Error::UnusablePublicKey,
            xeddsa::xeddsa::Error::InvalidSignature => Error::InvalidSignature,
        })
}

/// Wrap an exact 16-byte inventory key with the first block of a 32-byte
/// X25519 shared secret using the Android protocol's AES-128-ECB format.
pub fn wrap_inventory_key(shared_secret: &[u8], inventory_key: &[u8]) -> Result<[u8; 16], Error> {
    let key = aes_key(shared_secret)?;
    if inventory_key.len() != INVENTORY_KEY_SIZE {
        return Err(Error::InvalidLength);
    }
    let mut block = aes::Block::default();
    block.copy_from_slice(inventory_key);
    let cipher = Aes128::new_from_slice(&key[..]).map_err(|_| Error::InvalidLength)?;
    cipher.encrypt_block(&mut block);
    Ok(block.into())
}

/// Unwrap an exact 16-byte inventory-key block.
pub fn unwrap_inventory_key(
    shared_secret: &[u8],
    encrypted_key: &[u8],
) -> Result<Zeroizing<[u8; 16]>, Error> {
    let key = aes_key(shared_secret)?;
    if encrypted_key.len() != INVENTORY_KEY_SIZE {
        return Err(Error::InvalidLength);
    }
    let mut block = aes::Block::default();
    block.copy_from_slice(encrypted_key);
    let cipher = Aes128::new_from_slice(&key[..]).map_err(|_| Error::InvalidLength)?;
    cipher.decrypt_block(&mut block);
    let unwrapped_key = Zeroizing::new(
        block
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidLength)?,
    );
    block.zeroize();
    Ok(unwrapped_key)
}

fn aes_key(shared_secret: &[u8]) -> Result<Zeroizing<[u8; 16]>, Error> {
    if shared_secret.len() != PUBLIC_KEY_SIZE {
        return Err(Error::InvalidLength);
    }
    let key = shared_secret[..INVENTORY_KEY_SIZE]
        .try_into()
        .map_err(|_| Error::InvalidLength)?;
    Ok(Zeroizing::new(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVICE_ID: &str = "device-1";
    const CATEGORY_ID: &str = "cat";
    const REQUESTER_PUBLIC: [u8; 32] = [0x22; 32];
    const RESPONDER_PUBLIC: [u8; 32] = [0x33; 32];
    const ENCRYPTED_KEY: [u8; 16] = [0x44; 16];
    const KEY_VECTOR_PRIVATE: [u8; 32] = [
        0xf8, 0xce, 0xd4, 0x2b, 0x07, 0xe7, 0x81, 0x0a, 0x04, 0xcc, 0x85, 0x4b, 0x03, 0x57, 0x6d,
        0xf1, 0xe4, 0xc0, 0xfe, 0xb1, 0x6d, 0x68, 0x5e, 0x0a, 0xc0, 0x42, 0x5e, 0x1c, 0x3c, 0x5e,
        0xb2, 0x47,
    ];

    #[test]
    fn android_curve25519_fixture_interoperates_in_both_directions() {
        const FIXTURE: &str = include_str!("../interop/fixture.properties");
        fn field<'a>(fixture: &'a str, name: &str) -> &'a str {
            fixture
                .lines()
                .find_map(|line| line.strip_prefix(&format!("{name}=")))
                .expect("fixture field")
        }
        fn bytes(fixture: &str, name: &str) -> Vec<u8> {
            let value = field(fixture, name);
            assert_eq!(value.len() % 2, 0);
            value
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect()
        }

        let message = field(FIXTURE, "message").as_bytes();
        let rust_private = bytes(FIXTURE, "rust_private");
        let rust_signer = KeyPair::from_private_bytes(&rust_private).unwrap();
        let rust_public = bytes(FIXTURE, "rust_public");
        assert_eq!(rust_signer.public_key().as_slice(), rust_public);
        verify(&rust_public, message, &bytes(FIXTURE, "rust_signature")).unwrap();

        let android_signature = bytes(FIXTURE, "android_signature");
        verify(&rust_public, message, &android_signature).unwrap();

        let android_public = bytes(FIXTURE, "android_public");
        let android_private = bytes(FIXTURE, "android_private");
        assert_eq!(
            KeyPair::from_private_bytes(&android_private)
                .unwrap()
                .public_key()
                .as_slice(),
            android_public
        );
        let shared = rust_signer.agree(&android_public).unwrap();
        assert_eq!(&*shared, bytes(FIXTURE, "shared_secret").as_slice());
    }

    #[test]
    fn type3_responder_authenticates_target_and_matches_android_response_contract() {
        let responder = EnrollmentSecrets::generate();
        let requester = EnrollmentSecrets::generate();
        let requester_ephemeral = KeyPair::generate();
        let requester_public = requester.signing_public_key();
        let requester_temp = requester_ephemeral.public_key();
        let signed_request = KeyRequestSignedData {
            device_sequence_number: 19,
            device_id: Some(DEVICE_ID),
            category_id: None,
            data_type: 3,
            temp_key: &requester_temp,
        }
        .serialize()
        .unwrap();
        let request_signature = requester.sign(&signed_request);
        let response = respond_to_type3_request(
            &responder,
            DEVICE_ID,
            &requester_public,
            Type3KeyRequest {
                server_sequence_number: 71,
                sender_sequence_number: 19,
                device_id: Some(DEVICE_ID),
                category_id: None,
                data_type: 3,
                temp_key: &requester_temp,
                signature: &request_signature,
            },
        )
        .unwrap();

        assert_eq!(response.request_server_sequence_number, 71);
        let response_signed_data = KeyResponseSignedData {
            request: &signed_request,
            requester_signing_public_key: &requester_public,
            responder_temp_key: &response.temp_key,
            encrypted_key: &response.encrypted_key,
        }
        .serialize()
        .unwrap();
        verify(
            &responder.signing_public_key(),
            &response_signed_data,
            &response.signature,
        )
        .unwrap();

        let shared = requester_ephemeral.agree(&response.temp_key).unwrap();
        assert_eq!(
            &*unwrap_inventory_key(&shared[..], &response.encrypted_key).unwrap(),
            &*responder.inventory_key()
        );
        assert!(response_signed_data.ends_with(&signed_request));
    }

    #[test]
    fn type3_responder_rejects_wrong_device_category_type_signature_and_low_order_key() {
        let responder = EnrollmentSecrets::generate();
        let requester = EnrollmentSecrets::generate();
        let requester_public = requester.signing_public_key();
        let requester_ephemeral = KeyPair::generate();
        let temp_key = requester_ephemeral.public_key();
        let base = KeyRequestSignedData {
            device_sequence_number: 2,
            device_id: Some(DEVICE_ID),
            category_id: None,
            data_type: 3,
            temp_key: &temp_key,
        };
        let signature = requester.sign(&base.serialize().unwrap());
        let invoke = |device_id, category_id, data_type, temp_key: &[u8], signature: &[u8]| {
            respond_to_type3_request(
                &responder,
                DEVICE_ID,
                &requester_public,
                Type3KeyRequest {
                    server_sequence_number: 1,
                    sender_sequence_number: 2,
                    device_id,
                    category_id,
                    data_type,
                    temp_key,
                    signature,
                },
            )
        };
        assert_eq!(
            invoke(Some("other"), None, 3, &temp_key, &signature)
                .err()
                .unwrap(),
            Error::InvalidRequest
        );
        assert_eq!(
            invoke(Some(DEVICE_ID), Some(CATEGORY_ID), 3, &temp_key, &signature)
                .err()
                .unwrap(),
            Error::InvalidRequest
        );
        assert_eq!(
            invoke(Some(DEVICE_ID), None, 2, &temp_key, &signature)
                .err()
                .unwrap(),
            Error::InvalidRequest
        );
        let mut bad_signature = signature;
        bad_signature[0] ^= 1;
        assert_eq!(
            invoke(Some(DEVICE_ID), None, 3, &temp_key, &bad_signature)
                .err()
                .unwrap(),
            Error::InvalidSignature
        );
        let low_order_temp = [0; 32];
        let low_order_data = KeyRequestSignedData {
            temp_key: &low_order_temp,
            ..base
        }
        .serialize()
        .unwrap();
        let low_order_signature = requester.sign(&low_order_data);
        assert_eq!(
            invoke(
                Some(DEVICE_ID),
                None,
                3,
                &low_order_temp,
                &low_order_signature
            )
            .err()
            .unwrap(),
            Error::UnusablePublicKey
        );
        assert_eq!(
            respond_to_type3_request(
                &responder,
                DEVICE_ID,
                &requester_public,
                Type3KeyRequest {
                    server_sequence_number: 1,
                    sender_sequence_number: -1,
                    device_id: Some(DEVICE_ID),
                    category_id: None,
                    data_type: 3,
                    temp_key: &temp_key,
                    signature: &signature,
                },
            )
            .err()
            .unwrap(),
            Error::InvalidSequence
        );
        assert_eq!(
            respond_to_type3_request(
                &responder,
                DEVICE_ID,
                &requester_public,
                Type3KeyRequest {
                    server_sequence_number: 1,
                    sender_sequence_number: MAX_SAFE_INTEGER as i64 + 1,
                    device_id: Some(DEVICE_ID),
                    category_id: None,
                    data_type: 3,
                    temp_key: &temp_key,
                    signature: &signature,
                },
            )
            .err()
            .unwrap(),
            Error::InvalidSequence
        );
        assert_eq!(
            respond_to_type3_request(
                &responder,
                DEVICE_ID,
                &requester_public,
                Type3KeyRequest {
                    server_sequence_number: MAX_SAFE_INTEGER + 1,
                    sender_sequence_number: 2,
                    device_id: Some(DEVICE_ID),
                    category_id: None,
                    data_type: 3,
                    temp_key: &temp_key,
                    signature: &signature,
                },
            )
            .err()
            .unwrap(),
            Error::InvalidSequence
        );
    }

    fn request<'a>(
        device_id: Option<&'a str>,
        category_id: Option<&'a str>,
    ) -> KeyRequestSignedData<'a> {
        KeyRequestSignedData {
            device_sequence_number: 0x0102_0304_0506_0708,
            device_id,
            category_id,
            data_type: 3,
            temp_key: &[0x11; 32],
        }
    }

    #[test]
    fn request_serialization_matches_android_with_null_fields() {
        let encoded = request(None, None).serialize().unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(&20_i32.to_be_bytes());
        expected.extend_from_slice(b"KeyRequestSignedData");
        expected.extend_from_slice(&0x0102_0304_0506_0708_i64.to_be_bytes());
        expected.push(0); // deviceId != null
        expected.push(0); // writeOptionalString(deviceId)
        expected.push(0); // writeOptionalString(categoryId)
        expected.extend_from_slice(&3_i32.to_be_bytes());
        expected.extend_from_slice(&[0x11; 32]);
        assert_eq!(encoded, expected);
    }

    #[test]
    fn request_serialization_matches_android_with_non_null_fields() {
        let encoded = request(Some(DEVICE_ID), Some(CATEGORY_ID))
            .serialize()
            .unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(&20_i32.to_be_bytes());
        expected.extend_from_slice(b"KeyRequestSignedData");
        expected.extend_from_slice(&0x0102_0304_0506_0708_i64.to_be_bytes());
        expected.extend_from_slice(&[1, 1]); // explicit bool and optional-string presence
        expected.extend_from_slice(&8_i32.to_be_bytes());
        expected.extend_from_slice(DEVICE_ID.as_bytes());
        expected.push(1);
        expected.extend_from_slice(&3_i32.to_be_bytes());
        expected.extend_from_slice(CATEGORY_ID.as_bytes());
        expected.extend_from_slice(&3_i32.to_be_bytes());
        expected.extend_from_slice(&[0x11; 32]);
        assert_eq!(encoded, expected);
    }

    #[test]
    fn response_serialization_matches_android_fixture() {
        let request = request(Some(DEVICE_ID), Some(CATEGORY_ID))
            .serialize()
            .unwrap();
        let encoded = KeyResponseSignedData {
            request: &request,
            requester_signing_public_key: &REQUESTER_PUBLIC,
            responder_temp_key: &RESPONDER_PUBLIC,
            encrypted_key: &ENCRYPTED_KEY,
        }
        .serialize()
        .unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(&21_i32.to_be_bytes());
        expected.extend_from_slice(b"KeyResponseSignedData");
        expected.extend_from_slice(&32_i32.to_be_bytes());
        expected.extend_from_slice(&REQUESTER_PUBLIC);
        expected.extend_from_slice(&32_i32.to_be_bytes());
        expected.extend_from_slice(&RESPONDER_PUBLIC);
        expected.extend_from_slice(&16_i32.to_be_bytes());
        expected.extend_from_slice(&ENCRYPTED_KEY);
        expected.extend_from_slice(&request);
        assert_eq!(encoded, expected);
    }

    #[test]
    fn x25519_public_key_matches_rfc7748_vector() {
        let secret = [
            0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2,
            0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5,
            0x1d, 0xb9, 0x2c, 0x2a,
        ];
        let pair = KeyPair::from_private_bytes(&secret).unwrap();
        assert_eq!(
            pair.public_key(),
            [
                0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e,
                0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e,
                0xaa, 0x9b, 0x4e, 0x6a,
            ]
        );
    }

    #[test]
    fn xeddsa_signs_and_rejects_wrong_key_message_and_signature() {
        let signer = KeyPair::from_private_bytes(&KEY_VECTOR_PRIVATE).unwrap();
        let message = b"TimeLimit XEdDSA primitive";
        let signature = signer.sign(message);
        verify(&signer.public_key(), message, &signature).unwrap();

        let wrong_signer = KeyPair::from_private_bytes(&[0x52; 32]).unwrap();
        assert_eq!(
            verify(&wrong_signer.public_key(), message, &signature),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            verify(&signer.public_key(), b"different message", &signature),
            Err(Error::InvalidSignature)
        );
        let mut changed = signature;
        changed[0] ^= 1;
        assert_eq!(
            verify(&signer.public_key(), message, &changed),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn xeddsa_key_derivation_matches_crate_known_answer_vector() {
        use xeddsa::CalculateKeyPair;

        let private = XEdPrivateKey::from(&KEY_VECTOR_PRIVATE);
        let (signing_key, verifying_key) = private.calculate_key_pair(0);
        assert_eq!(
            signing_key,
            [
                0xf8, 0xce, 0xd4, 0x2b, 0x07, 0xe7, 0x81, 0x0a, 0x04, 0xcc, 0x85, 0x4b, 0x03, 0x57,
                0x6d, 0xf1, 0xe4, 0xc0, 0xfe, 0xb1, 0x6d, 0x68, 0x5e, 0x0a, 0xc0, 0x42, 0x5e, 0x1c,
                0x3c, 0x5e, 0xb2, 0x47,
            ]
        );
        assert_eq!(
            verifying_key,
            [
                0xd7, 0x6d, 0x40, 0x33, 0x2e, 0xd1, 0x13, 0x88, 0xca, 0xa6, 0x9b, 0x50, 0x67, 0x6d,
                0x63, 0x08, 0x25, 0xcd, 0xda, 0xd0, 0x32, 0x46, 0xed, 0xd6, 0x1e, 0xd3, 0xca, 0x72,
                0xe6, 0xcb, 0x2c, 0x2e,
            ]
        );
    }

    #[test]
    fn xeddsa_rejects_low_order_public_key_forgery() {
        let mut signature = [0u8; SIGNATURE_SIZE];
        signature[0] = 1;
        assert_eq!(
            verify(&[0; PUBLIC_KEY_SIZE], b"message", &signature),
            Err(Error::UnusablePublicKey)
        );
    }

    #[test]
    fn agreement_is_symmetric_and_rejects_low_order_and_bad_lengths() {
        let left = KeyPair::from_private_bytes(&[0x21; 32]).unwrap();
        let right = KeyPair::from_private_bytes(&[0x42; 32]).unwrap();
        assert_eq!(
            left.agree(&right.public_key()).unwrap(),
            right.agree(&left.public_key()).unwrap()
        );
        assert_eq!(left.agree(&[0; 32]), Err(Error::UnusablePublicKey));
        assert_eq!(left.agree(&[1; 31]), Err(Error::InvalidLength));
    }

    #[test]
    fn aes_wrap_unwrap_is_exactly_one_block_and_checks_lengths() {
        let mut shared = [0u8; 32];
        shared[..16].copy_from_slice(&[
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ]);
        let key = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        let wrapped = wrap_inventory_key(&shared, &key).unwrap();
        assert_eq!(
            wrapped,
            [
                0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60, 0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66,
                0xef, 0x97,
            ]
        );
        assert_eq!(&*unwrap_inventory_key(&shared, &wrapped).unwrap(), &key);
        assert_eq!(
            wrap_inventory_key(&shared[..31], &key),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            wrap_inventory_key(&shared, &key[..15]),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            unwrap_inventory_key(&shared, &[0; 15]),
            Err(Error::InvalidLength)
        );
    }

    #[test]
    fn malformed_serializer_inputs_fail_closed() {
        let bad_key = KeyRequestSignedData {
            temp_key: &[0; 31],
            ..request(None, None)
        };
        assert_eq!(bad_key.serialize(), Err(Error::InvalidLength));
        let bad_sequence = KeyRequestSignedData {
            device_sequence_number: -1,
            ..request(None, None)
        };
        assert_eq!(bad_sequence.serialize(), Err(Error::InvalidSequence));
        assert_eq!(
            verify(&[0; 31], b"message", &[0; 64]),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            verify(&[0; 32], b"message", &[0; 63]),
            Err(Error::InvalidLength)
        );
        assert_eq!(
            KeyResponseSignedData {
                request: &[],
                requester_signing_public_key: &[0; 31],
                responder_temp_key: &RESPONDER_PUBLIC,
                encrypted_key: &ENCRYPTED_KEY,
            }
            .serialize(),
            Err(Error::InvalidLength)
        );
    }
}
