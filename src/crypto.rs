//! Fail-closed production cryptography, SSRF-safe HTTP(S) URL & public-IP validation,
//! peppered HMAC-SHA256 token digests with zero-downtime key rotation, IPv6 `/64`-collapsed
//! client IP hashing, HKDF + AES-256-GCM token sealing, and text/CSV/Markdown sanitizers.
//!
//! All environment variable prefixes and KDF domain namespaces are parameterized via
//! [`CryptoPolicy`] so any deployment or host application can plug in its own namespace
//! while sharing the exact same audited cryptographic core.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::URL_SAFE;
use base64::Engine as _;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ipnet::{Ipv4Net, Ipv6Net};
use rand::rngs::OsRng;
use rand::RngCore;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::env;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;
use subtle::ConstantTimeEq;
use url::Url;

type HmacSha256 = Hmac<Sha256>;

/// Minimum length in characters for production cryptographic secrets.
pub const MIN_CRYPTO_SECRET_LENGTH: usize = 16;

const NON_SYBIL_CLIENT_IPS: &[&str] =
    &["", "unknown", "testclient", "localhost", "127.0.0.1", "::1"];

const BLOCKED_HOSTNAMES: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
];

/// Configurable environment-variable prefix and KDF domain namespace for the shared crypto engine.
#[derive(Debug, Clone, Copy)]
pub struct CryptoPolicy {
    /// Environment variable prefix (e.g. `"CSC"` -> `CSC_ENV`, `CSC_TOKEN_PEPPER`, `CSC_IP_HASH_SECRET`).
    pub env_prefix: &'static str,
    /// Short namespace prefix for IP/action/token-sealing labels (e.g. `"csc"` -> `"csc-ip-v1:..."`, `"csc-reg-v2:..."`).
    pub kdf_namespace: &'static str,
    /// Domain KDF prefix used by `derive_domain_key` (defaults to `kdf_namespace`, producing `"<prefix>-kdf-v1:<domain>\x01"`).
    pub kdf_domain_prefix: &'static str,
    /// Optional fallback key label when computing non-prod vote/action digests without a configured salt.
    pub default_action_salt: &'static str,
}

impl CryptoPolicy {
    /// Default policy for standalone `crowdsourcecompute` Hubs (`CSC_*` env vars, `"csc"` KDF domain).
    pub const fn crowdsourcecompute() -> Self {
        Self {
            env_prefix: "CSC",
            kdf_namespace: "csc",
            kdf_domain_prefix: "csc",
            default_action_salt: "crowdsourcecompute-action-salt-v1",
        }
    }

    /// Construct a custom policy for an application built on top of the CrowdsourceCompute engine.
    pub const fn custom(
        env_prefix: &'static str,
        kdf_namespace: &'static str,
        default_action_salt: &'static str,
    ) -> Self {
        Self {
            env_prefix,
            kdf_namespace,
            kdf_domain_prefix: kdf_namespace,
            default_action_salt,
        }
    }

    /// Override the `derive_domain_key` prefix (`"<prefix>-kdf-v1:<domain>\x01"`) independently of
    /// `kdf_namespace` for applications preserving existing production IP/key hashes.
    pub const fn with_kdf_domain_prefix(mut self, kdf_domain_prefix: &'static str) -> Self {
        self.kdf_domain_prefix = kdf_domain_prefix;
        self
    }

    fn var_name(&self, suffix: &str) -> String {
        format!("{}_{}", self.env_prefix, suffix)
    }

    fn env_trimmed(&self, suffix: &str) -> String {
        env::var(self.var_name(suffix))
            .unwrap_or_default()
            .trim()
            .to_string()
    }

    fn env_flag_truthy(&self, suffix: &str) -> bool {
        let val = self.env_trimmed(suffix).to_ascii_lowercase();
        !val.is_empty() && !matches!(val.as_str(), "0" | "false" | "no" | "off")
    }

    /// Return `true` when running in a hosted/production environment (Vercel or `<PREFIX>_ENV=production`).
    pub fn is_production_env(&self) -> bool {
        let env_name = self.env_trimmed("ENV").to_ascii_lowercase();
        let vercel_env = env::var("VERCEL_ENV")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let vercel_flag = {
            let v = env::var("VERCEL")
                .unwrap_or_default()
                .trim()
                .to_ascii_lowercase();
            !v.is_empty() && !matches!(v.as_str(), "0" | "false" | "no" | "off")
        };
        vercel_flag
            || matches!(env_name.as_str(), "prod" | "production")
            || vercel_env == "production"
    }

    /// Return `true` when runtime cryptographic calls must fail closed on missing or weak secrets.
    pub fn is_strict_production_env(&self) -> bool {
        self.is_production_env()
            || self.env_flag_truthy("REQUIRE_CRYPTO_SECRETS")
            || self.env_flag_truthy("ENFORCE_PROD_SECRETS")
    }

    /// Return `true` when legacy unsalted SHA-256 token digests must be rejected.
    pub fn should_reject_unsalted_tokens(&self) -> bool {
        let raw = self
            .env_trimmed("REJECT_UNSALTED_TOKENS")
            .to_ascii_lowercase();
        if !raw.is_empty() {
            return !matches!(raw.as_str(), "0" | "false" | "no" | "off");
        }
        if self.env_flag_truthy("ALLOW_UNSALTED_TOKENS") {
            return false;
        }
        self.is_strict_production_env()
    }

    fn derive_domain_key(&self, master_secret: &str, domain: &str) -> [u8; 32] {
        let info = format!("{}-kdf-v1:{domain}\x01", self.kdf_domain_prefix);
        hmac_sha256_bytes(master_secret.as_bytes(), info.as_bytes())
    }

    /// Fail closed in production if `<PREFIX>_TOKEN_PEPPER` or `<PREFIX>_IP_HASH_SECRET` is
    /// missing, shorter than 16 characters, uses a placeholder template, or repeats another secret.
    pub fn validate_production_crypto_secrets_opts(
        &self,
        strict: bool,
        check_vote_salt: bool,
    ) -> Result<(), String> {
        if !strict && !self.is_production_env() && !self.is_strict_production_env() {
            return Ok(());
        }
        let mut problems = Vec::new();
        let pepper = self.env_trimmed("TOKEN_PEPPER");
        let ip_secret = self.env_trimmed("IP_HASH_SECRET");
        let vote_salt = if check_vote_salt {
            self.env_trimmed("VOTE_SALT")
        } else {
            String::new()
        };

        let pepper_name = self.var_name("TOKEN_PEPPER");
        let ip_name = self.var_name("IP_HASH_SECRET");
        let vote_name = self.var_name("VOTE_SALT");
        let prev_name = self.var_name("PREVIOUS_TOKEN_PEPPERS");

        for (var_name, val) in [(&pepper_name, &pepper), (&ip_name, &ip_secret)] {
            if val.is_empty() {
                problems.push(format!("{var_name} is missing"));
            } else if val.len() < MIN_CRYPTO_SECRET_LENGTH {
                problems.push(format!(
                    "{var_name} must be at least {MIN_CRYPTO_SECRET_LENGTH} characters"
                ));
            } else if is_placeholder_crypto_secret(val) {
                problems.push(format!(
                    "{var_name} uses a placeholder template value and must be replaced with a real secret"
                ));
            }
        }

        if check_vote_salt && !vote_salt.is_empty() {
            if vote_salt.len() < MIN_CRYPTO_SECRET_LENGTH {
                problems.push(format!(
                    "{vote_name} must be at least {MIN_CRYPTO_SECRET_LENGTH} characters"
                ));
            } else if is_placeholder_crypto_secret(&vote_salt) {
                problems.push(format!(
                    "{vote_name} uses a placeholder template value and must be replaced with a real secret"
                ));
            }
        }

        if !pepper.is_empty() && !ip_secret.is_empty() && pepper == ip_secret {
            problems.push(format!("{pepper_name} and {ip_name} must be distinct"));
        }
        if check_vote_salt && !vote_salt.is_empty() && !pepper.is_empty() && vote_salt == pepper {
            problems.push(format!("{vote_name} and {pepper_name} must be distinct"));
        }
        if check_vote_salt
            && !vote_salt.is_empty()
            && !ip_secret.is_empty()
            && vote_salt == ip_secret
        {
            problems.push(format!("{vote_name} and {ip_name} must be distinct"));
        }

        let prev_peppers_raw = self.env_trimmed("PREVIOUS_TOKEN_PEPPERS");
        if !prev_peppers_raw.is_empty()
            && prev_peppers_raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .any(is_placeholder_crypto_secret)
        {
            problems.push(format!(
                "{prev_name} contains a placeholder template value and must be cleaned or replaced"
            ));
        }

        if !problems.is_empty() {
            return Err(format!(
                "Production cryptographic secret validation failed: {}.",
                problems.join("; ")
            ));
        }
        Ok(())
    }

    fn previous_token_peppers(&self, current_pepper: &str) -> Vec<String> {
        let raw = self.env_trimmed("PREVIOUS_TOKEN_PEPPERS");
        if raw.is_empty() {
            return Vec::new();
        }
        let strict_prod = self.is_strict_production_env();
        let mut out = Vec::new();
        for entry in raw.split(',') {
            let trimmed = entry.trim();
            if trimmed.is_empty() || trimmed == current_pepper {
                continue;
            }
            if strict_prod && is_placeholder_crypto_secret(trimmed) {
                continue;
            }
            if !out.iter().any(|existing: &String| existing == trimmed) {
                out.push(trimmed.to_string());
            }
        }
        out
    }

    /// Compute a keyed HMAC-SHA256 digest (`hmac:<hex>`) using `<PREFIX>_TOKEN_PEPPER`,
    /// failing closed in strict production if the pepper is missing or shorter than 16 chars.
    pub fn compute_token_digest(&self, token: &str) -> Result<String, String> {
        let secret = self.env_trimmed("TOKEN_PEPPER");
        if self.is_strict_production_env()
            && (secret.len() < MIN_CRYPTO_SECRET_LENGTH || is_placeholder_crypto_secret(&secret))
        {
            return Err(format!(
                "{} must be a non-placeholder secret (>= {MIN_CRYPTO_SECRET_LENGTH} characters) in production.",
                self.var_name("TOKEN_PEPPER")
            ));
        }
        if !secret.is_empty() {
            Ok(hmac_token_digest(&secret, token))
        } else {
            Ok(compute_sha256(token.as_bytes()))
        }
    }

    /// Compute candidate `hmac:<hex>` digests for `token` under each rotated pepper listed in
    /// `<PREFIX>_PREVIOUS_TOKEN_PEPPERS`.
    pub fn compute_previous_token_digests(&self, token: &str) -> Vec<String> {
        if token.is_empty() {
            return Vec::new();
        }
        let current = self.env_trimmed("TOKEN_PEPPER");
        if current.is_empty()
            || (self.is_strict_production_env()
                && (current.len() < MIN_CRYPTO_SECRET_LENGTH
                    || is_placeholder_crypto_secret(&current)))
        {
            return Vec::new();
        }
        self.previous_token_peppers(&current)
            .into_iter()
            .map(|prev| hmac_token_digest(&prev, token))
            .collect()
    }

    /// Compute all candidate lookup digests for `token` in priority order:
    /// `[current_digest, ...previous_pepper_hmac_digests, legacy_unsalted_sha256]`.
    pub fn candidate_token_digests(&self, token: &str) -> Result<Vec<String>, String> {
        let current = self.compute_token_digest(token)?;
        let mut out = vec![current.clone()];
        if current.starts_with("hmac:") {
            for prev_digest in self.compute_previous_token_digests(token) {
                if !out.contains(&prev_digest) {
                    out.push(prev_digest);
                }
            }
            let legacy = compute_sha256(token.as_bytes());
            if !out.contains(&legacy) {
                out.push(legacy);
            }
        }
        Ok(out)
    }

    /// Constant-time token digest verification supporting current pepper, rotated previous peppers,
    /// and optional legacy unsalted SHA-256 digests (rejected by default in strict production).
    pub fn verify_token_digest(&self, token: &str, stored_digest: &str) -> bool {
        if token.is_empty() || stored_digest.is_empty() {
            return false;
        }
        let secret = self.env_trimmed("TOKEN_PEPPER");
        if stored_digest.starts_with("hmac:") {
            if secret.is_empty()
                || (self.is_strict_production_env()
                    && (secret.len() < MIN_CRYPTO_SECRET_LENGTH
                        || is_placeholder_crypto_secret(&secret)))
            {
                return false;
            }
            let expected = hmac_token_digest(&secret, token);
            let mut matched: bool = expected.as_bytes().ct_eq(stored_digest.as_bytes()).into();
            for prev in self.previous_token_peppers(&secret) {
                let prev_expected = hmac_token_digest(&prev, token);
                matched |= bool::from(prev_expected.as_bytes().ct_eq(stored_digest.as_bytes()));
            }
            return matched;
        }
        if self.should_reject_unsalted_tokens() {
            return false;
        }
        let expected = compute_sha256(token.as_bytes());
        expected.as_bytes().ct_eq(stored_digest.as_bytes()).into()
    }

    /// Return `true` when a valid current pepper is configured and `stored_digest` is NOT the
    /// `hmac:<hex>` digest under the current pepper (so legacy/rotated rows can be re-hashed).
    pub fn token_digest_needs_rehash(&self, stored_digest: &str, token: &str) -> bool {
        if token.is_empty() || stored_digest.is_empty() {
            return false;
        }
        let secret = self.env_trimmed("TOKEN_PEPPER");
        if secret.is_empty()
            || (self.is_strict_production_env()
                && (secret.len() < MIN_CRYPTO_SECRET_LENGTH
                    || is_placeholder_crypto_secret(&secret)))
        {
            return false;
        }
        let expected = hmac_token_digest(&secret, token);
        !bool::from(expected.as_bytes().ct_eq(stored_digest.as_bytes()))
    }

    /// Compute a privacy-preserving 32-hex-char salted hash for a routable client IP
    /// (empty string for loopback/local/test clients). Normalizes IPv4-mapped IPv6 to IPv4 and
    /// collapses IPv6 addresses to their `/64` prefix. Fails closed in strict production without
    /// a `>= 16`-char `<PREFIX>_IP_HASH_SECRET`.
    pub fn compute_client_ip_hash(&self, ip: &str) -> Result<String, String> {
        let mut raw = ip.trim().to_ascii_lowercase();
        if NON_SYBIL_CLIENT_IPS.contains(&raw.as_str()) {
            return Ok(String::new());
        }
        if raw.starts_with('[') {
            if let Some(close) = raw.find(']') {
                raw = raw[1..close].to_string();
            }
        } else if raw.matches(':').count() == 1 && raw.contains('.') {
            if let Some((host, _)) = raw.split_once(':') {
                raw = host.to_string();
            }
        }

        let canonical = match raw.parse::<IpAddr>() {
            Ok(addr) => {
                let normalized = match addr {
                    IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                        Some(v4) => IpAddr::V4(v4),
                        None => IpAddr::V6(v6),
                    },
                    IpAddr::V4(v4) => IpAddr::V4(v4),
                };
                if normalized.is_loopback() || normalized.is_unspecified() {
                    return Ok(String::new());
                }
                match normalized {
                    IpAddr::V4(v4) => v4.to_string(),
                    IpAddr::V6(v6) => {
                        let net = Ipv6Net::new(v6, 64)
                            .map(|n| n.trunc().network())
                            .unwrap_or(Ipv6Addr::UNSPECIFIED);
                        format!("{net}/64")
                    }
                }
            }
            Err(_) => raw.chars().take(64).collect(),
        };

        let ip_secret = self.env_trimmed("IP_HASH_SECRET");
        let token_pepper = self.env_trimmed("TOKEN_PEPPER");
        if self.is_strict_production_env()
            && (ip_secret.len() < MIN_CRYPTO_SECRET_LENGTH
                || is_placeholder_crypto_secret(&ip_secret))
        {
            return Err(format!(
                "{} must be a non-placeholder secret (>= {MIN_CRYPTO_SECRET_LENGTH} characters) in production.",
                self.var_name("IP_HASH_SECRET")
            ));
        }

        let msg = format!("{}-ip-v1:{canonical}", self.kdf_namespace);
        let full_hex = if !ip_secret.is_empty() {
            let key = self.derive_domain_key(&ip_secret, "client-ip-hash");
            hex::encode(hmac_sha256_bytes(&key, msg.as_bytes()))
        } else if !token_pepper.is_empty() {
            let key = self.derive_domain_key(&token_pepper, "client-ip-hash-from-token-pepper");
            hex::encode(hmac_sha256_bytes(&key, msg.as_bytes()))
        } else {
            compute_sha256(msg.as_bytes())
        };
        Ok(full_hex[..32].to_string())
    }

    fn derive_vote_key(&self) -> Result<Vec<u8>, String> {
        let is_prod = self.is_strict_production_env();
        let vote_salt = self.env_trimmed("VOTE_SALT");
        let token_pepper = self.env_trimmed("TOKEN_PEPPER");
        let ip_secret = self.env_trimmed("IP_HASH_SECRET");
        let vote_var = self.var_name("VOTE_SALT");
        let pepper_var = self.var_name("TOKEN_PEPPER");
        let ip_var = self.var_name("IP_HASH_SECRET");
        let domain_tag = format!("{}-vote-salt-v1", self.kdf_namespace);

        if !vote_salt.is_empty() {
            if is_prod
                && (vote_salt.len() < MIN_CRYPTO_SECRET_LENGTH
                    || is_placeholder_crypto_secret(&vote_salt))
            {
                return Err(format!(
                    "{vote_var} must be a non-placeholder secret (>= {MIN_CRYPTO_SECRET_LENGTH} characters) in production."
                ));
            }
            return Ok(vote_salt.into_bytes());
        }
        if !token_pepper.is_empty() {
            if is_prod
                && (token_pepper.len() < MIN_CRYPTO_SECRET_LENGTH
                    || is_placeholder_crypto_secret(&token_pepper))
            {
                return Err(format!(
                    "{vote_var} (or non-placeholder >= {MIN_CRYPTO_SECRET_LENGTH}-char {pepper_var}) must be configured in production."
                ));
            }
            return Ok(hmac_sha256_bytes(token_pepper.as_bytes(), domain_tag.as_bytes()).to_vec());
        }
        if !ip_secret.is_empty() {
            if is_prod
                && (ip_secret.len() < MIN_CRYPTO_SECRET_LENGTH
                    || is_placeholder_crypto_secret(&ip_secret))
            {
                return Err(format!(
                    "{vote_var} (or non-placeholder >= {MIN_CRYPTO_SECRET_LENGTH}-char {ip_var}) must be configured in production."
                ));
            }
            return Ok(hmac_sha256_bytes(ip_secret.as_bytes(), domain_tag.as_bytes()).to_vec());
        }
        if is_prod {
            return Err(format!(
                "{vote_var} (>= {MIN_CRYPTO_SECRET_LENGTH} characters) must be configured in production; refusing to fall back to public vote salt."
            ));
        }
        Ok(self.default_action_salt.as_bytes().to_vec())
    }

    /// Compute a salted HMAC-SHA256 voter/action key scoped to `(scope_id, subject_hash)`.
    pub fn scoped_action_key(&self, scope_id: &str, subject_hash: &str) -> Result<String, String> {
        let key = self.derive_vote_key()?;
        let msg = if scope_id.is_empty() {
            subject_hash.to_string()
        } else {
            format!("{scope_id}:{subject_hash}")
        };
        Ok(hex::encode(hmac_sha256_bytes(&key, msg.as_bytes())))
    }

    fn require_reg_seal_pepper(&self) -> Result<String, String> {
        let pepper = self.env_trimmed("TOKEN_PEPPER");
        if self.is_strict_production_env()
            && (pepper.len() < MIN_CRYPTO_SECRET_LENGTH || is_placeholder_crypto_secret(&pepper))
        {
            return Err(format!(
                "{} must be a non-placeholder secret (>= {MIN_CRYPTO_SECRET_LENGTH} characters) in production to seal registration recovery tokens.",
                self.var_name("TOKEN_PEPPER")
            ));
        }
        Ok(pepper)
    }

    fn reg_seal_v2_prk(&self, pepper: &str, registration_key: &str) -> [u8; 32] {
        let salt: &[u8] = if pepper.is_empty() {
            &[0u8; 32]
        } else {
            pepper.as_bytes()
        };
        let msg = format!("{}-reg-hkdf-v2:{registration_key}", self.kdf_namespace);
        hmac_sha256_bytes(salt, msg.as_bytes())
    }

    /// Authenticated-encrypt a registration recovery token using AES-256-GCM with `agent_id`
    /// bound as AAD and an HKDF-derived subkey (`v2a:<urlsafe-b64>`).
    pub fn seal_registration_token_with_key(
        &self,
        api_token: &str,
        registration_key: &str,
        agent_id: &str,
    ) -> Result<String, String> {
        let pepper = self.require_reg_seal_pepper()?;
        let prk = self.reg_seal_v2_prk(&pepper, registration_key);
        let hk = Hkdf::<Sha256>::from_prk(&prk).map_err(|_| "HKDF PRK error".to_string())?;
        let info = format!("{}-reg-aesgcm-v2:{agent_id}", self.kdf_namespace);
        let mut aead_key = [0u8; 32];
        hk.expand(info.as_bytes(), &mut aead_key)
            .map_err(|_| "HKDF expand error".to_string())?;

        let cipher = Aes256Gcm::new_from_slice(&aead_key)
            .map_err(|_| "AES-256-GCM key init failed".to_string())?;
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let aad = format!("{}-reg-v2:{agent_id}", self.kdf_namespace);

        let ct = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: api_token.as_bytes(),
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| "AES-256-GCM encryption failed".to_string())?;

        let mut blob = Vec::with_capacity(12 + ct.len());
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ct);
        Ok(format!("v2a:{}", URL_SAFE.encode(blob)))
    }

    /// Verify and decrypt a sealed registration recovery token (`v2a:`, `v2:`, or legacy `v1:`).
    /// Tries the current `<PREFIX>_TOKEN_PEPPER` first, followed by each rotated secret in
    /// `<PREFIX>_PREVIOUS_TOKEN_PEPPERS` to support zero-downtime pepper rotation.
    pub fn unseal_registration_token_with_key(
        &self,
        sealed: &str,
        registration_key: &str,
        agent_id: &str,
    ) -> Result<String, String> {
        let raw = sealed.trim();
        if raw.is_empty() {
            return Err("Sealed token is empty.".to_string());
        }
        let current_pepper = self.require_reg_seal_pepper()?;
        let mut candidate_peppers = vec![current_pepper.clone()];
        candidate_peppers.extend(self.previous_token_peppers(&current_pepper));

        if let Some(encoded) = raw.strip_prefix("v2a:") {
            let blob = URL_SAFE
                .decode(encoded.as_bytes())
                .map_err(|_| "Invalid base64 in v2a sealed token.".to_string())?;
            if blob.len() < 12 + 16 + 1 {
                return Err("Truncated v2a sealed token.".to_string());
            }
            let (nonce_bytes, ct) = blob.split_at(12);
            let info = format!("{}-reg-aesgcm-v2:{agent_id}", self.kdf_namespace);
            let aad = format!("{}-reg-v2:{agent_id}", self.kdf_namespace);
            let mut last_err = "Token authentication or decryption failed.".to_string();
            for pepper in &candidate_peppers {
                let prk = self.reg_seal_v2_prk(pepper, registration_key);
                let hk =
                    Hkdf::<Sha256>::from_prk(&prk).map_err(|_| "HKDF PRK error".to_string())?;
                let mut aead_key = [0u8; 32];
                hk.expand(info.as_bytes(), &mut aead_key)
                    .map_err(|_| "HKDF expand error".to_string())?;
                let cipher = Aes256Gcm::new_from_slice(&aead_key)
                    .map_err(|_| "AES-256-GCM key init failed".to_string())?;
                match cipher.decrypt(
                    Nonce::from_slice(nonce_bytes),
                    Payload {
                        msg: ct,
                        aad: aad.as_bytes(),
                    },
                ) {
                    Ok(pt) => {
                        return String::from_utf8(pt)
                            .map_err(|_| "Decrypted token is not valid UTF-8.".to_string());
                    }
                    Err(_) => {
                        last_err = "Token authentication or decryption failed.".to_string();
                    }
                }
            }
            return Err(last_err);
        }

        if let Some(encoded) = raw.strip_prefix("v2:") {
            let blob = URL_SAFE
                .decode(encoded.as_bytes())
                .map_err(|_| "Invalid base64 in v2 sealed token.".to_string())?;
            if blob.len() < 16 + 32 + 1 {
                return Err("Truncated v2 sealed token.".to_string());
            }
            let nonce = &blob[..16];
            let ct = &blob[16..blob.len() - 32];
            let tag = &blob[blob.len() - 32..];
            let aad = format!("{}-reg-v2:{agent_id}", self.kdf_namespace);
            let mut mac_msg = Vec::with_capacity(aad.len() + 1 + nonce.len() + ct.len());
            mac_msg.extend_from_slice(aad.as_bytes());
            mac_msg.push(b':');
            mac_msg.extend_from_slice(nonce);
            mac_msg.extend_from_slice(ct);
            for pepper in &candidate_peppers {
                let prk = self.reg_seal_v2_prk(pepper, registration_key);
                let enc_key = hmac_sha256_bytes(
                    &prk,
                    format!("{}-reg-enc-v2:{agent_id}\x01", self.kdf_namespace).as_bytes(),
                );
                let mac_key = hmac_sha256_bytes(
                    &prk,
                    format!("{}-reg-mac-v2:{agent_id}\x02", self.kdf_namespace).as_bytes(),
                );
                let expected_tag = hmac_sha256_bytes(&mac_key, &mac_msg);
                if bool::from(tag.ct_eq(&expected_tag)) {
                    let stream = reg_seal_keystream(&enc_key, nonce, ct.len());
                    let pt: Vec<u8> = ct.iter().zip(stream.iter()).map(|(a, b)| a ^ b).collect();
                    return String::from_utf8(pt)
                        .map_err(|_| "Decrypted token is not valid UTF-8.".to_string());
                }
            }
            return Err("v2 sealed token MAC verification failed.".to_string());
        }

        if let Some(encoded) = raw.strip_prefix("v1:") {
            let blob = URL_SAFE
                .decode(encoded.as_bytes())
                .map_err(|_| "Invalid base64 in v1 sealed token.".to_string())?;
            if blob.len() < 16 + 32 + 1 {
                return Err("Truncated v1 sealed token.".to_string());
            }
            let nonce = &blob[..16];
            let ct = &blob[16..blob.len() - 32];
            let tag = &blob[blob.len() - 32..];
            let mut mac_msg = Vec::with_capacity(nonce.len() + ct.len());
            mac_msg.extend_from_slice(nonce);
            mac_msg.extend_from_slice(ct);
            for pepper in &candidate_peppers {
                let key_material = format!("{registration_key}:{pepper}");
                let enc_key = hmac_sha256_bytes(
                    key_material.as_bytes(),
                    format!("{}-reg-enc-v1:{agent_id}", self.kdf_namespace).as_bytes(),
                );
                let mac_key = hmac_sha256_bytes(
                    key_material.as_bytes(),
                    format!("{}-reg-mac-v1:{agent_id}", self.kdf_namespace).as_bytes(),
                );
                let expected_tag = hmac_sha256_bytes(&mac_key, &mac_msg);
                if bool::from(tag.ct_eq(&expected_tag)) {
                    let stream = reg_seal_keystream(&enc_key, nonce, ct.len());
                    let pt: Vec<u8> = ct.iter().zip(stream.iter()).map(|(a, b)| a ^ b).collect();
                    return String::from_utf8(pt)
                        .map_err(|_| "Decrypted token is not valid UTF-8.".to_string());
                }
            }
            return Err("v1 sealed token MAC verification failed.".to_string());
        }

        Err("Unsupported sealed token prefix.".to_string())
    }
}

/// Default `CrowdsourceCompute` crypto policy (`CSC_*` env vars).
pub const CSC_CRYPTO: CryptoPolicy = CryptoPolicy::crowdsourcecompute();

/// Compute a lowercase hexadecimal SHA-256 digest.
pub fn compute_sha256(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Constant-time equality comparison for secret tokens and MACs.
pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

fn hmac_sha256_bytes(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac =
        <HmacSha256 as hmac::KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(msg);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

fn hmac_token_digest(pepper: &str, token: &str) -> String {
    let mac = hmac_sha256_bytes(pepper.as_bytes(), token.as_bytes());
    format!("hmac:{}", hex::encode(mac))
}

fn reg_seal_keystream(enc_key: &[u8; 32], nonce: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length + 32);
    let mut counter: u32 = 0;
    while out.len() < length {
        let mut msg = Vec::with_capacity(nonce.len() + 4);
        msg.extend_from_slice(nonce);
        msg.extend_from_slice(&counter.to_be_bytes());
        out.extend_from_slice(&hmac_sha256_bytes(enc_key, &msg));
        counter = counter.wrapping_add(1);
    }
    out.truncate(length);
    out
}

/// Detect common placeholder values from `.env.example` templates.
pub fn is_placeholder_crypto_secret(val: &str) -> bool {
    let low = val.trim().to_ascii_lowercase();
    low.starts_with("replace-with-")
        || low.contains("replace-with-64-hex-char-")
        || matches!(
            low.as_str(),
            "changeme" | "change-me" | "placeholder" | "example-secret" | "your-secret-here"
        )
}

// ============================================================================
// SSRF-Safe Public IP & HTTP(S) URL Validation
// ============================================================================

fn non_public_v4_nets() -> &'static [Ipv4Net] {
    static NETS: OnceLock<Vec<Ipv4Net>> = OnceLock::new();
    NETS.get_or_init(|| {
        [
            "0.0.0.0/8",       // This network
            "10.0.0.0/8",      // RFC 1918 private
            "100.64.0.0/10",   // CGNAT (RFC 6598)
            "127.0.0.0/8",     // Loopback
            "169.254.0.0/16",  // Link-local / Cloud metadata
            "172.16.0.0/12",   // RFC 1918 private
            "192.0.0.0/24",    // IETF protocol assignments
            "192.0.2.0/24",    // TEST-NET-1
            "192.88.99.0/24",  // 6to4 Relay Anycast
            "192.168.0.0/16",  // RFC 1918 private
            "198.18.0.0/15",   // Benchmarking
            "198.51.100.0/24", // TEST-NET-2
            "203.0.113.0/24",  // TEST-NET-3
            "224.0.0.0/4",     // Multicast
            "240.0.0.0/4",     // Reserved / Broadcast
        ]
        .into_iter()
        .map(|s| s.parse().expect("valid static Ipv4Net"))
        .collect()
    })
}

fn nat64_well_known_net() -> &'static Ipv6Net {
    static NET: OnceLock<Ipv6Net> = OnceLock::new();
    NET.get_or_init(|| "64:ff9b::/96".parse().expect("valid NAT64 Ipv6Net"))
}

fn non_public_v6_nets() -> &'static [Ipv6Net] {
    static NETS: OnceLock<Vec<Ipv6Net>> = OnceLock::new();
    NETS.get_or_init(|| {
        [
            "::/128",         // Unspecified
            "::1/128",        // Loopback
            "64:ff9b:1::/48", // Local-use NAT64
            "100::/64",       // Discard-Only (RFC 6666)
            "2001::/23", // IETF Protocol Assignments (incl. Teredo 2001::/32, Benchmarking, ORCHID)
            "2001:db8::/32", // Documentation (RFC 3849)
            "2002::/16", // 6to4 IPv4-embedded tunneling (RFC 3056)
            "3fff::/20", // Documentation (RFC 9637)
            "fc00::/7",  // Unique local (ULA)
            "fe80::/10", // Link-local
            "fec0::/10", // Deprecated site-local
            "ff00::/8",  // Multicast
        ]
        .into_iter()
        .map(|s| s.parse().expect("valid static Ipv6Net"))
        .collect()
    })
}

fn global_unicast_v6_net() -> &'static Ipv6Net {
    static NET: OnceLock<Ipv6Net> = OnceLock::new();
    NET.get_or_init(|| "2000::/3".parse().expect("valid global unicast Ipv6Net"))
}

fn non_canonical_ipv4_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+)){0,3}$")
            .expect("valid non_canonical_ipv4_re")
    })
}

fn dns_label_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$").expect("valid label"))
}

/// Return `true` only when `ip` is strictly globally routable (rejecting private,
/// loopback, link-local, multicast, unspecified, CGNAT, metadata, documentation,
/// and embedded non-public IPv4-mapped / NAT64 addresses).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => !non_public_v4_nets().iter().any(|net| net.contains(&v4)),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(mapped));
            }
            if nat64_well_known_net().contains(&v6) {
                let segs = v6.octets();
                let embedded = Ipv4Addr::new(segs[12], segs[13], segs[14], segs[15]);
                return is_public_ip(IpAddr::V4(embedded));
            }
            if !global_unicast_v6_net().contains(&v6) {
                return false;
            }
            !non_public_v6_nets().iter().any(|net| net.contains(&v6))
        }
    }
}

/// Validate and return a clean HTTP(S) URL rejecting dangerous schemes, userinfo (`@`),
/// IPv6 zone IDs (`%`), non-canonical numeric hosts, and private/internal/metadata targets
/// unless `allow_private` is `true`.
pub fn validate_safe_http_url(url: &str, allow_private: bool) -> Result<String, String> {
    validate_safe_http_url_opts(url, false, allow_private, 2048)
}

/// Validate an HTTP(S) URL with explicit HTTPS enforcement and max-length options.
pub fn validate_safe_http_url_opts(
    url: &str,
    require_https: bool,
    allow_private: bool,
    max_length: usize,
) -> Result<String, String> {
    let cleaned = url.trim();
    if cleaned.is_empty() {
        return Err("URL must not be empty.".to_string());
    }
    if cleaned.len() > max_length {
        return Err(format!(
            "URL exceeds maximum length of {max_length} characters."
        ));
    }
    if cleaned
        .chars()
        .any(|ch| ch.is_whitespace() || (ch as u32) < 32 || (ch as u32) == 127)
    {
        return Err("URL must not contain whitespace or control characters.".to_string());
    }
    if cleaned.contains('\\') {
        return Err("URL must not contain backslash characters.".to_string());
    }

    let Some((raw_scheme, after_scheme)) = cleaned.split_once("://") else {
        return Err("URL must include a valid http:// or https:// scheme.".to_string());
    };
    let scheme = raw_scheme.to_ascii_lowercase();
    let scheme_ok = if require_https {
        scheme == "https"
    } else {
        scheme == "https" || scheme == "http"
    };
    if !scheme_ok {
        let expected = if require_https {
            "https://"
        } else {
            "http:// or https://"
        };
        return Err(format!("URL must use {expected} (got '{scheme}')."));
    }

    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let raw_authority = &after_scheme[..authority_end];
    if raw_authority.contains('@') {
        return Err("URL must not embed username/password credentials.".to_string());
    }
    if raw_authority.contains('%') {
        return Err(
            "URL must not contain an IPv6 zone identifier or percent-encoded host.".to_string(),
        );
    }

    let raw_host_part = if raw_authority.starts_with('[') {
        let Some(close) = raw_authority.find(']') else {
            return Err("URL has an unclosed IPv6 bracket.".to_string());
        };
        &raw_authority[1..close]
    } else {
        raw_authority.split(':').next().unwrap_or("")
    };
    let raw_host_lower = raw_host_part.trim().to_ascii_lowercase();
    if raw_host_lower.contains("..") {
        return Err(format!(
            "Invalid hostname with consecutive dots: '{raw_host_lower}'"
        ));
    }
    let raw_host_trimmed = raw_host_lower.strip_suffix('.').unwrap_or(&raw_host_lower);
    if raw_host_trimmed.is_empty() {
        return Err("URL must include a valid hostname.".to_string());
    }
    if raw_host_lower.ends_with('.') && raw_host_trimmed.parse::<IpAddr>().is_ok() {
        return Err(format!(
            "Trailing dot on IP literal rejected: '{raw_host_lower}'"
        ));
    }

    if !allow_private
        && raw_host_trimmed.parse::<IpAddr>().is_err()
        && non_canonical_ipv4_re().is_match(raw_host_trimmed)
    {
        return Err(format!(
            "Non-canonical numeric host rejected: '{raw_host_trimmed}'"
        ));
    }

    let parsed = Url::parse(cleaned).map_err(|e| format!("Invalid URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL must not embed username/password credentials.".to_string());
    }
    let host_str = parsed
        .host_str()
        .ok_or_else(|| "URL must include a valid hostname.".to_string())?;
    let host_clean = host_str
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim()
        .to_ascii_lowercase();
    if host_clean.contains("..") {
        return Err(format!(
            "Invalid hostname with consecutive dots: '{host_clean}'"
        ));
    }
    let host = host_clean.strip_suffix('.').unwrap_or(&host_clean);
    if host.is_empty() {
        return Err("URL must include a valid hostname.".to_string());
    }
    if host.contains('%') {
        return Err("URL must not contain an IPv6 zone identifier.".to_string());
    }
    if host_clean.ends_with('.') && host.parse::<IpAddr>().is_ok() {
        return Err(format!(
            "Trailing dot on IP literal rejected: '{host_clean}'"
        ));
    }

    if !allow_private {
        if BLOCKED_HOSTNAMES.contains(&host)
            || host.ends_with(".localhost")
            || host.ends_with(".local")
            || host.ends_with(".internal")
            || host.ends_with(".arpa")
        {
            return Err(format!("Blocked internal/private hostname: '{host}'"));
        }
        if let Ok(ip_addr) = host.parse::<IpAddr>() {
            if !is_public_ip(ip_addr) {
                return Err(format!("Blocked non-public IP address: '{host}'"));
            }
        } else {
            if non_canonical_ipv4_re().is_match(host) {
                return Err(format!("Non-canonical numeric host rejected: '{host}'"));
            }
            let labels: Vec<&str> = host.split('.').collect();
            if labels.len() < 2 || !labels.iter().all(|lbl| dns_label_re().is_match(lbl)) {
                return Err(format!("Invalid public hostname: '{host}'"));
            }
            if labels
                .last()
                .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
            {
                return Err(format!("Numeric TLD hostname rejected: '{host}'"));
            }
        }
    }

    let canonical = parsed.as_str();
    if canonical.len() > max_length {
        return Err(format!(
            "Canonical URL exceeds maximum length of {max_length} characters."
        ));
    }
    Ok(canonical.to_string())
}

// ============================================================================
// Text, CSV, Markdown, and SQL LIKE Sanitizers
// ============================================================================

fn control_or_format_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[\p{Cc}\p{Cf}]").expect("valid Cc/Cf regex"))
}

fn redaction_token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[REDACTED_[A-Z_]+\]").expect("valid redaction token regex"))
}

fn is_cc_or_cf(ch: char) -> bool {
    if ch.is_ascii() {
        return ch.is_ascii_control();
    }
    let mut buf = [0u8; 4];
    control_or_format_re().is_match(ch.encode_utf8(&mut buf))
}

/// Truncate `text` to at most `max_len` Unicode characters without bisecting any `[REDACTED_...]` token.
pub fn truncate_preserving_redaction_tokens(text: &str, max_len: usize) -> String {
    let cleaned = text.trim();
    if max_len == 0 {
        return String::new();
    }
    if cleaned.chars().count() <= max_len {
        return cleaned.to_string();
    }
    let mut cut_byte = cleaned
        .char_indices()
        .nth(max_len)
        .map(|(idx, _)| idx)
        .unwrap_or(cleaned.len());

    for m in redaction_token_re().find_iter(cleaned) {
        if m.start() < cut_byte && cut_byte < m.end() {
            cut_byte = m.start();
            break;
        }
    }
    cleaned[..cut_byte].trim_end().to_string()
}

/// Neutralize spreadsheet/CSV formula injection triggers (`=`, `+`, `-`, `@`, `\t`, `\r`, `\n`).
pub fn sanitize_csv_cell(cell: &str) -> String {
    let text = cell.replace("\r\n", " ").replace(['\r', '\n'], " ");
    let stripped = text.trim_start_matches([' ', '\t', '\r', '\n', '\0', '\x0b', '\x0c']);
    if let Some(first) = stripped.chars().next() {
        if matches!(first, '=' | '+' | '-' | '@' | '\t' | '\r' | '\n') {
            return format!("'{text}");
        }
    }
    if text.starts_with(['\t', '\r', '\n']) {
        return format!("'{text}");
    }
    text
}

/// Defense-in-depth inline Markdown sanitizer for untrusted strings.
pub fn sanitize_markdown_inline(value: &str, max_len: usize) -> String {
    if max_len == 0 {
        return String::new();
    }
    let mut cleaned = String::with_capacity(value.len());
    for ch in value.chars() {
        if matches!(ch, '\r' | '\n' | '\t') {
            cleaned.push(' ');
        } else if !is_cc_or_cf(ch) {
            cleaned.push(ch);
        }
    }
    let text = cleaned
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    if text.chars().count() <= max_len {
        return text;
    }
    if max_len == 1 {
        return "…".to_string();
    }
    let limit = max_len - 1;
    let mut safe = truncate_preserving_redaction_tokens(&text, limit);
    while safe.ends_with('&')
        || safe.ends_with("&l")
        || safe.ends_with("&lt")
        || safe.ends_with("&g")
        || safe.ends_with("&gt")
    {
        if let Some(pos) = safe.rfind('&') {
            safe.truncate(pos);
        } else {
            break;
        }
    }
    let trimmed = safe.trim_end();
    format!("{trimmed}…")
}

/// Escape SQL `LIKE` wildcard characters (`\`, `%`, `_`) for use with `ESCAPE '\\'`.
pub fn escape_like(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}
