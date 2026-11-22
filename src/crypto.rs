//! Small, audited building blocks: random tokens, hashes, password hashing,
//! secret encryption, constant-time comparison, HMAC.

use aes_gcm::aead::{Aead, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut b);
    b
}

/// URL-safe random token with `n` bytes of entropy.
pub fn random_token(n: usize) -> String {
    URL_SAFE_NO_PAD.encode(random_bytes(n))
}

/// Short random id for database rows, e.g. `agt_5HueCGU8rMjxEXxiPuD5BDku`.
pub fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", bs58::encode(random_bytes(16)).into_string())
}

/// A password humans never type: agents' vaults store it. 24 base58 characters (~140 bits).
pub fn generate_password() -> String {
    let s = bs58::encode(random_bytes(24)).into_string();
    s.chars().take(24).collect()
}

/// Device-flow user code like `WDJB-MJHT`, from an alphabet without look-alike characters.
pub fn user_code() -> String {
    const ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXZ";
    let bytes = random_bytes(8);
    let chars: String = bytes
        .iter()
        .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
        .collect();
    format!("{}-{}", &chars[..4], &chars[4..])
}

pub fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn argon2() -> Argon2<'static> {
    // OWASP's argon2id baseline: 19 MiB, 2 iterations, 1 lane.
    let params = Params::new(19 * 1024, 2, 1, None).expect("valid argon2 params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

pub fn hash_password(password: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    argon2()
        .hash_password(password.as_bytes(), &salt)
        .expect("argon2 hash")
        .to_string()
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => argon2()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// AES-256-GCM with a random 12-byte nonce, stored as nonce || ciphertext.
pub fn encrypt(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new(key.into());
    let nonce_bytes = random_bytes(12);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let mut out = nonce_bytes.clone();
    out.extend(cipher.encrypt(nonce, plaintext).expect("aes-gcm encrypt"));
    out
}

pub fn decrypt(key: &[u8; 32], data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 12 {
        return None;
    }
    let cipher = Aes256Gcm::new(key.into());
    cipher
        .decrypt(Nonce::from_slice(&data[..12]), &data[12..])
        .ok()
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// Checks GitHub's `X-Hub-Signature-256: sha256=<hex>` header.
pub fn verify_github_signature(secret: &str, body: &[u8], header: &str) -> bool {
    let Some(hex_sig) = header.strip_prefix("sha256=") else {
        return false;
    };
    let Ok(sig) = hex::decode(hex_sig) else {
        return false;
    };
    ct_eq(&hmac_sha256(secret.as_bytes(), body), &sig)
}

pub mod totp {
    use totp_rs::{Algorithm, TOTP};

    /// 160-bit secret, as RFC 4226 recommends.
    pub fn new_secret() -> Vec<u8> {
        super::random_bytes(20)
    }

    fn build(secret: &[u8], account: &str) -> Option<TOTP> {
        TOTP::new(
            Algorithm::SHA1,
            6,
            1,
            30,
            secret.to_vec(),
            Some("PAS".into()),
            account.into(),
        )
        .ok()
    }

    /// (base32 secret, otpauth:// URI) to show once, for the agent's vault.
    pub fn provisioning(secret: &[u8], account: &str) -> (String, String) {
        let t = build(secret, account).expect("valid totp");
        (t.get_secret_base32(), t.get_url())
    }

    pub fn check(secret: &[u8], account: &str, code: &str) -> bool {
        let code: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
        build(secret, account)
            .map(|t| t.check_current(&code).unwrap_or(false))
            .unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_roundtrip() {
        let pw = generate_password();
        assert_eq!(pw.len(), 24);
        let h = hash_password(&pw);
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password(&pw, &h));
        assert!(!verify_password("wrong", &h));
    }

    #[test]
    fn encryption_roundtrip() {
        let key = [7u8; 32];
        let ct = encrypt(&key, b"secret");
        assert_eq!(decrypt(&key, &ct).unwrap(), b"secret");
        assert!(decrypt(&[8u8; 32], &ct).is_none());
    }

    #[test]
    fn github_signature() {
        let sig = format!("sha256={}", hex::encode(hmac_sha256(b"s3cret", b"{}")));
        assert!(verify_github_signature("s3cret", b"{}", &sig));
        assert!(!verify_github_signature("other", b"{}", &sig));
        assert!(!verify_github_signature("s3cret", b"{}", "sha1=abc"));
    }

    #[test]
    fn user_codes() {
        let c = user_code();
        assert_eq!(c.len(), 9);
        assert_eq!(&c[4..5], "-");
    }

    #[test]
    fn totp_roundtrip() {
        let s = totp::new_secret();
        let (b32, url) = totp::provisioning(&s, "grok@prajwal");
        assert!(!b32.is_empty() && url.starts_with("otpauth://totp/"));
        let t = totp_rs::TOTP::new(
            totp_rs::Algorithm::SHA1,
            6,
            1,
            30,
            s.clone(),
            Some("PAS".into()),
            "grok@prajwal".into(),
        )
        .unwrap();
        assert!(totp::check(
            &s,
            "grok@prajwal",
            &t.generate_current().unwrap()
        ));
        assert!(!totp::check(&s, "grok@prajwal", "000000x"));
    }
}
