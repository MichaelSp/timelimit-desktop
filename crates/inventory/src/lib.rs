//! Versioned encrypted inventory containers.
//!
//! This crate implements the Android `CryptContainer` wire envelope for the
//! new desktop inventory format only. It does not parse inventory payloads,
//! exchange keys, persist counter state, or change legacy Android formats.

use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes128Gcm, Nonce, Tag,
};

/// Desktop-only encrypted inventory format. Android legacy formats remain 0--2.
pub const FORMAT_DESKTOP_INVENTORY: i32 = 3;
pub const KEY_SIZE: usize = 16;
pub const HEADER_SIZE: usize = 20;
pub const TAG_SIZE: usize = 16;
/// A hard input/output bound for untrusted inventory containers (16 MiB).
pub const MAX_PLAINTEXT_SIZE: usize = 16 * 1024 * 1024;
pub const MAX_CONTAINER_SIZE: usize = HEADER_SIZE + MAX_PLAINTEXT_SIZE + TAG_SIZE;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidKey,
    InvalidGeneration,
    InvalidCounter,
    InvalidContainer,
    ContainerTooLarge,
    AuthenticationFailed,
    RandomnessUnavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    pub generation: i64,
    pub counter: i64,
    pub iv: i32,
}

impl Header {
    pub const SIZE: usize = HEADER_SIZE;

    /// Parses and strictly validates the authenticated envelope header.
    pub fn read(input: &[u8]) -> Result<Self, Error> {
        validate_container_size(input.len())?;
        let header = Self {
            generation: i64::from_be_bytes(input[0..8].try_into().expect("fixed slice")),
            counter: i64::from_be_bytes(input[8..16].try_into().expect("fixed slice")),
            iv: i32::from_be_bytes(input[16..20].try_into().expect("fixed slice")),
        };
        validate_generation(header.generation)?;
        validate_counter(header.counter)?;
        Ok(header)
    }

    pub fn write(self, output: &mut [u8; HEADER_SIZE]) {
        output[0..8].copy_from_slice(&self.generation.to_be_bytes());
        output[8..16].copy_from_slice(&self.counter.to_be_bytes());
        output[16..20].copy_from_slice(&self.iv.to_be_bytes());
    }

    fn nonce(self) -> [u8; 12] {
        let mut nonce = [0; 12];
        nonce[0..4].copy_from_slice(&self.iv.to_be_bytes());
        nonce[4..12].copy_from_slice(&self.counter.to_be_bytes());
        nonce
    }
}

/// Encryption authority for one key generation.
///
/// The caller owns counter allocation. It must atomically and durably reserve a
/// unique non-negative counter for this key generation *before* calling
/// [`Encryptor::encrypt`]. This type deliberately holds no in-memory next
/// counter: RAM state cannot establish nonce uniqueness across a crash/restart.
pub struct Encryptor {
    key: [u8; KEY_SIZE],
    generation: i64,
}

impl Encryptor {
    pub fn new(key: &[u8], generation: i64) -> Result<Self, Error> {
        validate_generation(generation)?;
        let key: [u8; KEY_SIZE] = key.try_into().map_err(|_| Error::InvalidKey)?;
        Ok(Self { key, generation })
    }

    pub fn generation(&self) -> i64 {
        self.generation
    }

    /// Encrypts with a caller-supplied counter already durably reserved for this
    /// generation. A fresh IV is obtained from the OS CSPRNG.
    pub fn encrypt(&self, reserved_counter: i64, plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        if plaintext.len() > MAX_PLAINTEXT_SIZE {
            return Err(Error::ContainerTooLarge);
        }
        validate_counter(reserved_counter)?;
        let mut iv_bytes = [0; 4];
        getrandom::getrandom(&mut iv_bytes).map_err(|_| Error::RandomnessUnavailable)?;
        let header = Header {
            generation: self.generation,
            counter: reserved_counter,
            iv: i32::from_be_bytes(iv_bytes),
        };
        encrypt_with_header(&self.key, header, plaintext)
    }
}

/// Decrypts exactly a desktop inventory container.
pub fn decrypt(key: &[u8], input: &[u8]) -> Result<Vec<u8>, Error> {
    let key = checked_key(key)?;
    let header = Header::read(input)?;
    let mut ciphertext = input[HEADER_SIZE..].to_vec();
    let tag_bytes = ciphertext.split_off(ciphertext.len() - TAG_SIZE);
    let cipher = Aes128Gcm::new_from_slice(&key).map_err(|_| Error::InvalidKey)?;
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&header.nonce()),
            &aad(header.generation, FORMAT_DESKTOP_INVENTORY),
            &mut ciphertext,
            Tag::from_slice(&tag_bytes),
        )
        .map_err(|_| Error::AuthenticationFailed)?;
    Ok(ciphertext)
}

/// Builds Android-compatible AAD: generation alone for format zero; generation
/// followed by the big-endian i32 format for every versioned format.
pub fn aad(generation: i64, format: i32) -> Vec<u8> {
    if format == 0 {
        return generation.to_be_bytes().to_vec();
    }
    let mut result = Vec::with_capacity(12);
    result.extend_from_slice(&generation.to_be_bytes());
    result.extend_from_slice(&format.to_be_bytes());
    result
}

fn encrypt_with_header(
    key: &[u8; KEY_SIZE],
    header: Header,
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut ciphertext = plaintext.to_vec();
    let cipher = Aes128Gcm::new_from_slice(key).map_err(|_| Error::InvalidKey)?;
    let tag = cipher
        .encrypt_in_place_detached(
            Nonce::from_slice(&header.nonce()),
            &aad(header.generation, FORMAT_DESKTOP_INVENTORY),
            &mut ciphertext,
        )
        .map_err(|_| Error::InvalidContainer)?;
    let mut result = Vec::with_capacity(HEADER_SIZE + ciphertext.len() + TAG_SIZE);
    let mut header_bytes = [0; HEADER_SIZE];
    header.write(&mut header_bytes);
    result.extend_from_slice(&header_bytes);
    result.extend_from_slice(&ciphertext);
    result.extend_from_slice(&tag);
    Ok(result)
}

fn checked_key(key: &[u8]) -> Result<[u8; KEY_SIZE], Error> {
    key.try_into().map_err(|_| Error::InvalidKey)
}

fn validate_generation(generation: i64) -> Result<(), Error> {
    if generation < 0 {
        Err(Error::InvalidGeneration)
    } else {
        Ok(())
    }
}

fn validate_counter(counter: i64) -> Result<(), Error> {
    if counter < 0 {
        Err(Error::InvalidCounter)
    } else {
        Ok(())
    }
}

fn validate_container_size(size: usize) -> Result<(), Error> {
    if size < HEADER_SIZE + TAG_SIZE {
        Err(Error::InvalidContainer)
    } else if size > MAX_CONTAINER_SIZE {
        Err(Error::ContainerTooLarge)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    // Generated independently using Node.js crypto.createCipheriv("aes-128-gcm")
    // with nonce 102030400000000000000007 and the documented format-3 AAD.
    const FIXTURE: [u8; 61] = [
        0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 7, 0x10, 0x20, 0x30, 0x40, 0xdc, 0xa4, 0x5d,
        0xce, 0x63, 0x1c, 0x41, 0x57, 0xc8, 0x2a, 0x07, 0xbc, 0x0c, 0xb6, 0x5c, 0xb3, 0xcf, 0x4b,
        0xfe, 0x6b, 0x2d, 0x93, 0x9d, 0xd4, 0xb0, 0x81, 0xd5, 0x71, 0x1f, 0x98, 0x06, 0x26, 0x38,
        0x5f, 0x85, 0xcd, 0x34, 0x7f, 0xac, 0xde, 0x89,
    ];

    #[test]
    fn independent_known_answer_fixture_decrypts() {
        assert_eq!(
            decrypt(&KEY, &FIXTURE).unwrap(),
            b"desktop inventory fixture"
        );
        assert_eq!(aad(5, 0), [0, 0, 0, 0, 0, 0, 0, 5]);
        assert_eq!(
            aad(5, FORMAT_DESKTOP_INVENTORY),
            [0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 3]
        );
    }

    #[test]
    fn roundtrip_with_durably_reserved_counters() {
        let encryptor = Encryptor::new(&KEY, 7).unwrap();
        let first = encryptor.encrypt(9, b"one").unwrap();
        let second = encryptor.encrypt(10, b"two").unwrap();
        assert_eq!(Header::read(&first).unwrap().counter, 9);
        assert_eq!(Header::read(&second).unwrap().counter, 10);
        assert_eq!(decrypt(&KEY, &first).unwrap(), b"one");
        assert_eq!(decrypt(&KEY, &second).unwrap(), b"two");
    }

    #[test]
    fn persisted_reservation_survives_crash_before_encryptor_restart() {
        struct PersistedAllocation {
            next_counter: i64,
        }
        impl PersistedAllocation {
            // This models one durable transaction: on return, the stored next
            // counter is already advanced, even if the process crashes next.
            fn reserve(&mut self) -> i64 {
                let reserved = self.next_counter;
                self.next_counter += 1;
                reserved
            }
        }

        let mut allocation = PersistedAllocation { next_counter: 9 };
        let before_crash = {
            let encryptor = Encryptor::new(&KEY, 7).unwrap();
            let reserved = allocation.reserve();
            encryptor.encrypt(reserved, b"before crash").unwrap()
        };
        // Simulate process loss: only the already-persisted allocation remains.
        let restarted_encryptor = Encryptor::new(&KEY, 7).unwrap();
        let after_restart = restarted_encryptor
            .encrypt(allocation.reserve(), b"after restart")
            .unwrap();
        assert_eq!(Header::read(&before_crash).unwrap().counter, 9);
        assert_eq!(Header::read(&after_restart).unwrap().counter, 10);
        assert_eq!(decrypt(&KEY, &before_crash).unwrap(), b"before crash");
        assert_eq!(decrypt(&KEY, &after_restart).unwrap(), b"after restart");
    }

    #[test]
    fn tampering_is_rejected() {
        let mut input = FIXTURE;
        input[HEADER_SIZE + 1] ^= 1;
        assert_eq!(decrypt(&KEY, &input), Err(Error::AuthenticationFailed));
        input = FIXTURE;
        input[0] ^= 1;
        assert_eq!(decrypt(&KEY, &input), Err(Error::AuthenticationFailed));
    }

    #[test]
    fn headers_and_inputs_are_strictly_validated() {
        assert_eq!(Header::read(&[]), Err(Error::InvalidContainer));
        let mut invalid_generation = FIXTURE;
        invalid_generation[0] = 0x80;
        assert_eq!(
            Header::read(&invalid_generation),
            Err(Error::InvalidGeneration)
        );
        let mut invalid_counter = FIXTURE;
        invalid_counter[8] = 0x80;
        assert_eq!(Header::read(&invalid_counter), Err(Error::InvalidCounter));
        assert_eq!(decrypt(&KEY[..15], &FIXTURE), Err(Error::InvalidKey));
        assert_eq!(
            Encryptor::new(&KEY, 0).unwrap().encrypt(-1, b"x"),
            Err(Error::InvalidCounter)
        );
        assert_eq!(
            decrypt(&KEY, &vec![0; MAX_CONTAINER_SIZE + 1]),
            Err(Error::ContainerTooLarge)
        );
    }
}
