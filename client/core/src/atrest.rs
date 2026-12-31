//! Encryption of the secrets a client keeps on disk (account password, node key), bound to the machine or the app:
//! Windows DPAPI (user scope, machine scope for the service directory), Android a key wrapped by the Keystore,
//! macOS/Linux AES-256-GCM with a key derived from the hardware/machine id (a copied or backed-up file is useless
//! elsewhere; it does not protect against someone with access to this machine). Files written before this existed
//! are plain text: they are still read, and re-written sealed by [`read`].

use std::path::Path;

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

/// First characters of a sealed file.
const PREFIX: &str = "oneqseal1:";

pub fn is_sealed(text: &str) -> bool {
    text.starts_with(PREFIX)
}

#[cfg(windows)]
mod sys {
    use super::*;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN};

    fn call(input: &[u8], protect: bool, machine: bool) -> Result<Vec<u8>> {
        let inb = CRYPT_INTEGER_BLOB { cbData: input.len() as u32, pbData: input.as_ptr() as *mut u8 };
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
        let flags = CRYPTPROTECT_UI_FORBIDDEN | if machine { CRYPTPROTECT_LOCAL_MACHINE } else { 0 };
        let none = std::ptr::null_mut();
        // SAFETY: the input blob outlives the call; the output buffer is copied and then freed with LocalFree
        unsafe {
            let ok = if protect {
                CryptProtectData(&inb, std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null(), flags, &mut out)
            } else {
                CryptUnprotectData(&inb, none, std::ptr::null(), std::ptr::null(), std::ptr::null(), flags, &mut out)
            };
            if ok == 0 {
                return Err(anyhow!("DPAPI failed: {} (the file was sealed for another computer or user)", std::io::Error::last_os_error()));
            }
            let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            LocalFree(out.pbData.cast());
            Ok(v)
        }
    }

    pub fn seal(plain: &[u8], machine: bool) -> Result<Vec<u8>> {
        call(plain, true, machine)
    }
    pub fn unseal(blob: &[u8]) -> Result<Vec<u8>> {
        call(blob, false, false)
    }
}

#[cfg(not(windows))]
mod sys {
    use super::*;
    use aws_lc_rs::{aead, rand};

    #[cfg(target_os = "android")]
    pub static APP_KEY: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();

    #[cfg(target_os = "android")]
    fn key() -> Result<[u8; 32]> {
        APP_KEY.get().copied().ok_or_else(|| anyhow!("the storage key was not provided by the app"))
    }

    #[cfg(not(target_os = "android"))]
    fn key() -> Result<[u8; 32]> {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &[b"oneq-at-rest-v1:".as_slice(), &machine_id()?].concat());
        Ok(d.as_ref().try_into().expect("SHA-256 is 32 bytes"))
    }

    #[cfg(target_os = "macos")]
    fn machine_id() -> Result<Vec<u8>> {
        let mut id = [0u8; 16];
        let wait = libc::timespec { tv_sec: 5, tv_nsec: 0 };
        // SAFETY: `id` has the 16 bytes a uuid_t needs
        if unsafe { libc::gethostuuid(id.as_mut_ptr(), &wait) } != 0 {
            return Err(anyhow!("cannot read the hardware id: {}", std::io::Error::last_os_error()));
        }
        Ok(id.to_vec())
    }

    #[cfg(all(not(target_os = "macos"), not(target_os = "android")))]
    fn machine_id() -> Result<Vec<u8>> {
        ["/etc/machine-id", "/var/lib/dbus/machine-id"]
            .iter()
            .find_map(|p| std::fs::read_to_string(p).ok().map(|s| s.trim().as_bytes().to_vec()).filter(|s| !s.is_empty()))
            .ok_or_else(|| anyhow!("this system has no machine id"))
    }

    fn cipher() -> Result<aead::LessSafeKey> {
        let k = aead::UnboundKey::new(&aead::AES_256_GCM, &key()?).map_err(|_| anyhow!("cipher setup failed"))?;
        Ok(aead::LessSafeKey::new(k))
    }

    pub fn seal(plain: &[u8], _machine: bool) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 12];
        rand::fill(&mut nonce).map_err(|_| anyhow!("no randomness"))?;
        let mut data = plain.to_vec();
        cipher()?
            .seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::empty(), &mut data)
            .map_err(|_| anyhow!("encryption failed"))?;
        Ok([&nonce[..], &data[..]].concat())
    }

    pub fn unseal(blob: &[u8]) -> Result<Vec<u8>> {
        if blob.len() < 12 + 16 {
            return Err(anyhow!("the sealed file is damaged"));
        }
        let nonce = aead::Nonce::try_assume_unique_for_key(&blob[..12]).map_err(|_| anyhow!("the sealed file is damaged"))?;
        let mut data = blob[12..].to_vec();
        let n = cipher()?.open_in_place(nonce, aead::Aad::empty(), &mut data).map_err(|_| anyhow!("the file was sealed on another computer, or altered"))?.len();
        data.truncate(n);
        Ok(data)
    }
}

/// Android: the app hands over the key it keeps wrapped by the Keystore.
#[cfg(target_os = "android")]
pub fn set_app_key(k: [u8; 32]) {
    let _ = sys::APP_KEY.set(k);
}

/// `machine`: readable by every account of this computer that can read the file (the service); else by this user only
/// (the distinction exists on Windows only).
pub fn seal(plain: &str, machine: bool) -> Result<String> {
    Ok(format!("{PREFIX}{}", B64.encode(sys::seal(plain.as_bytes(), machine)?)))
}

/// The content of a secret file: unsealed, or as it is when it is still plain text. Trimmed.
pub fn open(stored: &str) -> Result<String> {
    let stored = stored.trim();
    let Some(b) = stored.strip_prefix(PREFIX) else { return Ok(stored.to_string()) };
    let plain = sys::unseal(&B64.decode(b).map_err(|_| anyhow!("the sealed file is damaged"))?)?;
    Ok(String::from_utf8(plain).map_err(|_| anyhow!("the sealed file is damaged"))?.trim().to_string())
}

fn for_service(path: &Path) -> bool {
    path.starts_with(crate::svc::service_dir())
}

/// Writes a secret sealed. An existing file keeps its permissions; a new one is private to the owner.
pub fn write(path: &Path, plain: &str) -> Result<()> {
    let text = seal(plain, for_service(path)).unwrap_or_else(|e| {
        // never lose a key because this system cannot seal it
        tracing::warn!("{}: stored without encryption: {e:#}", path.display());
        plain.to_string()
    });
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    use std::io::Write;
    o.open(path).and_then(|mut f| f.write_all(format!("{text}\n").as_bytes())).with_context(|| format!("write {}", path.display()))
}

/// Reads one of the client's own secret files, sealing it if it is still plain text.
pub fn read(path: &Path) -> Result<String> {
    let stored = std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let plain = open(&stored).with_context(|| format!("read {}", path.display()))?;
    if !is_sealed(stored.trim()) && !plain.is_empty() {
        if let Err(e) = write(path, &plain) {
            tracing::debug!("{e:#}"); // not ours to write (e.g. a read-only file): it stays readable as before
        }
    }
    Ok(plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_on_disk_and_plain_files_are_migrated() {
        let p = std::env::temp_dir().join(format!("oneq-atrest-{}", std::process::id()));
        std::fs::write(&p, "s3cret-value\n").unwrap();
        assert_eq!(read(&p).unwrap(), "s3cret-value");
        let stored = std::fs::read_to_string(&p).unwrap();
        assert!(is_sealed(&stored) && !stored.contains("s3cret"));
        assert_eq!(read(&p).unwrap(), "s3cret-value");
        assert!(open("oneqseal1:AAAA").is_err());
        std::fs::remove_file(p).unwrap();
    }
}
