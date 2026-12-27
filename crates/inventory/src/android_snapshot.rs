//! Android installed-app base snapshots (format 1).
use crate::{Error, Header, HEADER_SIZE, MAX_PLAINTEXT_SIZE, TAG_SIZE};
use aes_gcm::{
    aead::{AeadInPlace, KeyInit},
    Aes128Gcm, Nonce, Tag,
};
use flate2::{read::ZlibDecoder, write::ZlibEncoder, Compression};
use std::io::{Read, Write};

pub const FORMAT_APP_LIST_V2: i32 = 1;
pub const FORMAT_APP_DIFF_V2: i32 = 2;
pub const MAX_SNAPSHOT_SIZE: usize = MAX_PLAINTEXT_SIZE;
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub apps: Vec<App>,
    pub activities: Vec<Activity>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct App {
    pub package_name: String,
    pub title: String,
    pub is_launchable: bool,
    pub recommendation: Recommendation,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Activity {
    pub package_name: String,
    pub class_name: String,
    pub title: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recommendation {
    Blacklist,
    None,
    Whitelist,
}
#[derive(Debug, PartialEq, Eq)]
pub enum SnapshotError {
    Container(Error),
    InvalidCompression,
    InvalidDer,
    TooLarge,
}
impl From<Error> for SnapshotError {
    fn from(e: Error) -> Self {
        Self::Container(e)
    }
}

/// Encrypt with a counter durably reserved for this key generation.
pub fn encrypt(
    key: &[u8],
    generation: i64,
    reserved_counter: i64,
    snapshot: &Snapshot,
) -> Result<Vec<u8>, SnapshotError> {
    let der = encode_der(snapshot)?;
    encrypt_der(key, generation, reserved_counter, FORMAT_APP_LIST_V2, &der)
}

/// Encrypt an empty Android diff referring to the specified base header.
pub fn encrypt_empty_diff(
    key: &[u8],
    generation: i64,
    reserved_counter: i64,
    base_generation: i64,
    base_counter: i64,
) -> Result<Vec<u8>, SnapshotError> {
    crate::validate_generation(base_generation)?;
    crate::validate_counter(base_counter)?;
    let mut body = vec![0x30, 0x0a, 0x30, 0x04, 0x30, 0, 0x30, 0, 0x30, 0, 0x30, 0];
    for value in [base_generation, base_counter] {
        let bytes = value.to_be_bytes();
        let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
        let start = if start < bytes.len() && bytes[start] & 0x80 != 0 {
            start - 1
        } else {
            start
        };
        tlv(2, &bytes[start..], &mut body);
    }
    let mut der = Vec::new();
    tlv(0x30, &body, &mut der);
    encrypt_der(key, generation, reserved_counter, FORMAT_APP_DIFF_V2, &der)
}

fn encrypt_der(
    key: &[u8],
    generation: i64,
    reserved_counter: i64,
    format: i32,
    der: &[u8],
) -> Result<Vec<u8>, SnapshotError> {
    let key = crate::checked_key(key)?;
    crate::validate_generation(generation)?;
    crate::validate_counter(reserved_counter)?;
    let mut compressor = ZlibEncoder::new(Vec::new(), Compression::default());
    compressor
        .write_all(der)
        .map_err(|_| SnapshotError::InvalidCompression)?;
    let mut data = compressor
        .finish()
        .map_err(|_| SnapshotError::InvalidCompression)?;
    if data.len() > MAX_SNAPSHOT_SIZE {
        return Err(SnapshotError::TooLarge);
    }
    let mut iv = [0; 4];
    getrandom::getrandom(&mut iv).map_err(|_| Error::RandomnessUnavailable)?;
    let header = Header {
        generation,
        counter: reserved_counter,
        iv: i32::from_be_bytes(iv),
    };
    let cipher = Aes128Gcm::new_from_slice(&key).map_err(|_| Error::InvalidKey)?;
    let tag = cipher
        .encrypt_in_place_detached(
            Nonce::from_slice(&header.nonce()),
            &crate::aad(generation, format),
            &mut data,
        )
        .map_err(|_| Error::InvalidContainer)?;
    let mut header_bytes = [0; HEADER_SIZE];
    header.write(&mut header_bytes);
    let mut result = header_bytes.to_vec();
    result.extend_from_slice(&data);
    result.extend_from_slice(&tag);
    Ok(result)
}

/// Authenticate, inflate and decode an Android base snapshot.
pub fn decrypt(key: &[u8], input: &[u8]) -> Result<Snapshot, SnapshotError> {
    let key = crate::checked_key(key)?;
    let header = Header::read(input)?;
    let mut data = input[HEADER_SIZE..input.len() - TAG_SIZE].to_vec();
    let cipher = Aes128Gcm::new_from_slice(&key).map_err(|_| Error::InvalidKey)?;
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&header.nonce()),
            &crate::aad(header.generation, FORMAT_APP_LIST_V2),
            &mut data,
            Tag::from_slice(&input[input.len() - TAG_SIZE..]),
        )
        .map_err(|_| Error::AuthenticationFailed)?;
    let mut decoder = ZlibDecoder::new(data.as_slice());
    let mut der = Vec::new();
    decoder
        .by_ref()
        .take((MAX_SNAPSHOT_SIZE + 1) as u64)
        .read_to_end(&mut der)
        .map_err(|_| SnapshotError::InvalidCompression)?;
    if der.len() > MAX_SNAPSHOT_SIZE {
        return Err(SnapshotError::TooLarge);
    }
    if decoder.total_in() != data.len() as u64 {
        return Err(SnapshotError::InvalidCompression);
    }
    decode_der(&der)
}
fn tlv(tag: u8, value: &[u8], output: &mut Vec<u8>) {
    output.push(tag);
    if value.len() < 128 {
        output.push(value.len() as u8);
    } else {
        let bytes = value.len().to_be_bytes();
        let start = bytes.iter().position(|&b| b != 0).unwrap();
        output.push(0x80 | (bytes.len() - start) as u8);
        output.extend_from_slice(&bytes[start..]);
    }
    output.extend_from_slice(value);
}
fn string(s: &str, out: &mut Vec<u8>) {
    tlv(12, s.as_bytes(), out);
}
fn encode_der(snapshot: &Snapshot) -> Result<Vec<u8>, SnapshotError> {
    let mut apps = Vec::new();
    for app in &snapshot.apps {
        let mut item = Vec::new();
        string(&app.package_name, &mut item);
        string(&app.title, &mut item);
        tlv(1, &[if app.is_launchable { 255 } else { 0 }], &mut item);
        // Android's integer writer emits an empty value for zero.
        tlv(
            10,
            match app.recommendation {
                Recommendation::Blacklist => &[255],
                Recommendation::None => &[],
                Recommendation::Whitelist => &[1],
            },
            &mut item,
        );
        tlv(48, &item, &mut apps);
        if apps.len() > MAX_SNAPSHOT_SIZE {
            return Err(SnapshotError::TooLarge);
        }
    }
    let mut activities = Vec::new();
    for activity in &snapshot.activities {
        let mut item = Vec::new();
        string(&activity.package_name, &mut item);
        string(&activity.class_name, &mut item);
        string(&activity.title, &mut item);
        tlv(48, &item, &mut activities);
        if activities.len() > MAX_SNAPSHOT_SIZE {
            return Err(SnapshotError::TooLarge);
        }
    }
    let mut body = Vec::new();
    tlv(48, &apps, &mut body);
    tlv(48, &activities, &mut body);
    let mut result = Vec::new();
    tlv(48, &body, &mut result);
    if result.len() > MAX_SNAPSHOT_SIZE {
        return Err(SnapshotError::TooLarge);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    const KEY: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    #[test]
    fn empty_diff_android_wire_format() {
        for (base_generation, base_counter, integers) in [
            (0, 0, vec![2, 0, 2, 0]),
            (128, 255, vec![2, 2, 0, 128, 2, 2, 0, 255]),
            (
                i64::MAX,
                1,
                vec![2, 8, 127, 255, 255, 255, 255, 255, 255, 255, 2, 1, 1],
            ),
        ] {
            let encrypted = encrypt_empty_diff(&KEY, 5, 7, base_generation, base_counter).unwrap();
            let header = Header::read(&encrypted).unwrap();
            assert_eq!((header.generation, header.counter), (5, 7));
            let mut compressed = encrypted[HEADER_SIZE..encrypted.len() - TAG_SIZE].to_vec();
            Aes128Gcm::new_from_slice(&KEY)
                .unwrap()
                .decrypt_in_place_detached(
                    Nonce::from_slice(&header.nonce()),
                    &crate::aad(5, 2),
                    &mut compressed,
                    Tag::from_slice(&encrypted[encrypted.len() - TAG_SIZE..]),
                )
                .unwrap();
            let mut der = Vec::new();
            ZlibDecoder::new(compressed.as_slice())
                .read_to_end(&mut der)
                .unwrap();
            let mut expected = vec![
                0x30,
                (12 + integers.len()) as u8,
                0x30,
                10,
                0x30,
                4,
                0x30,
                0,
                0x30,
                0,
                0x30,
                0,
                0x30,
                0,
            ];
            expected.extend(integers);
            assert_eq!(der, expected);
            assert!(decrypt(&KEY, &encrypted).is_err());
        }
        assert_eq!(
            encrypt_empty_diff(&KEY, 1, 1, -1, 0),
            Err(SnapshotError::Container(Error::InvalidGeneration))
        );
        assert_eq!(
            encrypt_empty_diff(&KEY, 1, 1, 0, -1),
            Err(SnapshotError::Container(Error::InvalidCounter))
        );
    }
    // Node.js zlib and AES-GCM, with Android's DER, nonce and AAD.
    const FIXTURE: [u8; 68] = [
        0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 7, 16, 32, 48, 64, 192, 93, 29, 181, 36, 99,
        3, 103, 65, 37, 63, 245, 74, 34, 82, 207, 127, 71, 249, 102, 169, 40, 45, 94, 10, 148, 11,
        161, 122, 216, 188, 214, 81, 98, 115, 62, 198, 249, 18, 6, 123, 84, 232, 90, 49, 111, 4,
        29,
    ];
    #[test]
    fn independent_fixture() {
        let expected = Snapshot {
            apps: vec![App {
                package_name: "app".into(),
                title: "Tit".into(),
                is_launchable: true,
                recommendation: Recommendation::Blacklist,
            }],
            activities: vec![],
        };
        assert_eq!(decrypt(&KEY, &FIXTURE).unwrap(), expected);
        assert_eq!(
            encode_der(&expected).unwrap(),
            [
                0x30, 0x16, 0x30, 0x12, 0x30, 0x10, 0x0c, 3, 97, 112, 112, 0x0c, 3, 84, 105, 116,
                1, 1, 255, 10, 1, 255, 0x30, 0
            ]
        );
        assert_eq!(
            crate::decrypt(&KEY, &FIXTURE),
            Err(Error::AuthenticationFailed)
        );
    }
    #[test]
    fn roundtrip_and_tampering() {
        let snapshot = Snapshot {
            apps: vec![
                App {
                    package_name: "de.example".into(),
                    title: "Übersicht".into(),
                    is_launchable: false,
                    recommendation: Recommendation::None,
                },
                App {
                    package_name: "x".into(),
                    title: "".into(),
                    is_launchable: true,
                    recommendation: Recommendation::Whitelist,
                },
            ],
            activities: vec![Activity {
                package_name: "x".into(),
                class_name: "Main".into(),
                title: "Start".into(),
            }],
        };
        let mut encoded = encrypt(&KEY, 5, 7, &snapshot).unwrap();
        assert_eq!(decrypt(&KEY, &encoded).unwrap(), snapshot);
        encoded[HEADER_SIZE] ^= 1;
        assert_eq!(
            decrypt(&KEY, &encoded),
            Err(SnapshotError::Container(Error::AuthenticationFailed))
        );
    }
    #[test]
    fn malformed_der_rejected() {
        assert_eq!(decode_der(&[48, 0]), Err(SnapshotError::InvalidDer));
        assert_eq!(
            decode_der(&[48, 4, 48, 0, 48, 0, 0]),
            Err(SnapshotError::InvalidDer)
        );
        assert_eq!(
            decode_der(&[48, 0x81, 4, 48, 0, 48, 0]),
            Err(SnapshotError::InvalidDer)
        );
    }
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, tag: u8) -> Result<&'a [u8], SnapshotError> {
        let data = self.0;
        if data.len() < 2 || data[0] != tag {
            return Err(SnapshotError::InvalidDer);
        }
        let first = data[1];
        let (len, offset) = if first < 128 {
            (first as usize, 2usize)
        } else {
            let n = (first & 127) as usize;
            if n == 0 || n > std::mem::size_of::<usize>() || data.len() < 2 + n || data[2] == 0 {
                return Err(SnapshotError::InvalidDer);
            }
            let mut len = 0usize;
            for b in &data[2..2 + n] {
                len = len
                    .checked_mul(256)
                    .and_then(|x| x.checked_add(*b as usize))
                    .ok_or(SnapshotError::InvalidDer)?;
            }
            if len < 128 {
                return Err(SnapshotError::InvalidDer);
            }
            (len, 2 + n)
        };
        let end = offset
            .checked_add(len)
            .filter(|&x| x <= data.len())
            .ok_or(SnapshotError::InvalidDer)?;
        self.0 = &data[end..];
        Ok(&data[offset..end])
    }
    fn string(&mut self) -> Result<String, SnapshotError> {
        Ok(String::from_utf8_lossy(self.take(12)?).into_owned())
    }
    fn end(&self) -> Result<(), SnapshotError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(SnapshotError::InvalidDer)
        }
    }
}
fn decode_der(data: &[u8]) -> Result<Snapshot, SnapshotError> {
    let mut outer = Reader(data);
    let mut root = Reader(outer.take(48)?);
    outer.end()?;
    let mut apps = Reader(root.take(48)?);
    let mut activities = Reader(root.take(48)?);
    root.end()?;
    let mut result = Snapshot::default();
    while !apps.0.is_empty() {
        let mut r = Reader(apps.take(48)?);
        let package_name = r.string()?;
        let title = r.string()?;
        let is_launchable = match r.take(1)? {
            [0] => false,
            [255] => true,
            _ => return Err(SnapshotError::InvalidDer),
        };
        let recommendation = match r.take(10)? {
            [] | [0] => Recommendation::None,
            [255] => Recommendation::Blacklist,
            [1] => Recommendation::Whitelist,
            _ => return Err(SnapshotError::InvalidDer),
        };
        r.end()?;
        result.apps.push(App {
            package_name,
            title,
            is_launchable,
            recommendation,
        });
    }
    while !activities.0.is_empty() {
        let mut r = Reader(activities.take(48)?);
        let package_name = r.string()?;
        let class_name = r.string()?;
        let title = r.string()?;
        r.end()?;
        result.activities.push(Activity {
            package_name,
            class_name,
            title,
        });
    }
    Ok(result)
}
