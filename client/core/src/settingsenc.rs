//! Encrypted settings files. Every client exports and imports only this envelope, keyed by the user's account
//! password. It is the same format as `server-go/exportcrypto` (the admin page's download): the key is derived with
//! Argon2id (64 MiB, 3 passes), then AES-256-GCM. Version 1 files (scrypt) are still read.

use anyhow::{anyhow, bail, Result};
use aws_lc_rs::{aead, rand};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};

const FORMAT: &str = "oneq-settings-enc";
const VERSION: u32 = 2;
const ARGON_KIB: u32 = 64 * 1024;
const ARGON_T: u32 = 3;
const SALT: usize = 16;
const NONCE: usize = 12;
pub const MIN_PASS: usize = 8;

#[derive(Serialize, Deserialize)]
struct Envelope {
    format: String,
    version: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    scrypt_n: u64,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    scrypt_r: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    scrypt_p: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    argon2_m_kib: u32,
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    argon2_t: u32,
    blob: String,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}
fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn cipher(k: &[u8; 32]) -> Result<aead::LessSafeKey> {
    let k = aead::UnboundKey::new(&aead::AES_256_GCM, k).map_err(|_| anyhow!("cipher setup failed"))?;
    Ok(aead::LessSafeKey::new(k))
}

/// The parameters come from the file, so they are bounded: a crafted file must not exhaust memory or time.
fn derive(pass: &str, salt: &[u8], e: &Envelope) -> Result<[u8; 32]> {
    let bad = || anyhow!("Unsupported key derivation parameters.");
    let mut k = [0u8; 32];
    match e.version {
        1 if e.scrypt_n.is_power_of_two() && (1 << 14..=1 << 18).contains(&e.scrypt_n) && e.scrypt_r == 8 && e.scrypt_p == 1 => {
            let params = scrypt::Params::new(e.scrypt_n.trailing_zeros() as u8, 8, 1, 32).map_err(|_| bad())?;
            scrypt::scrypt(pass.as_bytes(), salt, &params, &mut k).map_err(|_| bad())?;
        }
        2 if (19 * 1024..=256 * 1024).contains(&e.argon2_m_kib) && (1..=8).contains(&e.argon2_t) => {
            let params = argon2::Params::new(e.argon2_m_kib, e.argon2_t, 1, Some(32)).map_err(|_| bad())?;
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
                .hash_password_into(pass.as_bytes(), salt, &mut k)
                .map_err(|_| anyhow!("key derivation failed"))?;
        }
        1 | 2 => return Err(bad()),
        v => bail!("Unsupported settings version {v}."),
    }
    Ok(k)
}

pub fn encrypt(pass: &str, plain: &str) -> Result<String> {
    if pass.len() < MIN_PASS {
        bail!("Type your account password (at least {MIN_PASS} characters): the file is encrypted with it.");
    }
    let (mut salt, mut nonce) = ([0u8; SALT], [0u8; NONCE]);
    rand::fill(&mut salt).map_err(|_| anyhow!("no randomness"))?;
    rand::fill(&mut nonce).map_err(|_| anyhow!("no randomness"))?;
    let mut e = Envelope { format: FORMAT.into(), version: VERSION, scrypt_n: 0, scrypt_r: 0, scrypt_p: 0, argon2_m_kib: ARGON_KIB, argon2_t: ARGON_T, blob: String::new() };
    let mut data = plain.as_bytes().to_vec();
    cipher(&derive(pass, &salt, &e)?)?
        .seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::empty(), &mut data)
        .map_err(|_| anyhow!("encryption failed"))?;
    e.blob = B64.encode([&salt[..], &nonce[..], &data[..]].concat());
    Ok(serde_json::to_string(&e)?)
}

pub fn decrypt(pass: &str, text: &str) -> Result<String> {
    let e: Envelope = serde_json::from_str(text.trim()).ok().filter(|e: &Envelope| e.format == FORMAT).ok_or_else(|| anyhow!("Not an encrypted oneq settings file."))?;
    let blob = B64.decode(&e.blob).map_err(|_| anyhow!("The file is damaged."))?;
    if blob.len() < SALT + NONCE + 16 {
        bail!("The file is damaged.");
    }
    let (salt, rest) = blob.split_at(SALT);
    let (nonce, data) = rest.split_at(NONCE);
    let nonce = aead::Nonce::try_assume_unique_for_key(nonce).map_err(|_| anyhow!("The file is damaged."))?;
    let mut data = data.to_vec();
    let plain = cipher(&derive(pass, salt, &e)?)?
        .open_in_place(nonce, aead::Aad::empty(), &mut data)
        .map_err(|_| anyhow!("Wrong password, or the file was altered."))?;
    Ok(std::str::from_utf8(plain).map_err(|_| anyhow!("The file is damaged."))?.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_wrong_password_and_tampering() {
        let f = encrypt("correct horse", "{\"a\":1}").unwrap();
        assert!(!f.contains("\"a\""));
        assert_eq!(decrypt("correct horse", &f).unwrap(), "{\"a\":1}");
        assert!(decrypt("wrong password", &f).is_err());
        let mut v: serde_json::Value = serde_json::from_str(&f).unwrap();
        let mut blob = B64.decode(v["blob"].as_str().unwrap()).unwrap();
        *blob.last_mut().unwrap() ^= 1;
        v["blob"] = B64.encode(blob).into();
        assert!(decrypt("correct horse", &v.to_string()).is_err());
        v["argon2_m_kib"] = (1u32 << 30).into();
        assert!(decrypt("correct horse", &v.to_string()).is_err());
        assert!(encrypt("short", "x").is_err());
        assert!(decrypt("correct horse", "{\"format\":\"oneq-settings\"}").is_err());
    }
}
