use crate::authority::Authority;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::ServerConfig;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

#[derive(Debug)]
pub struct SniResolver {
    authority: Arc<Authority>,
    fallback_name: String,
    cache: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl std::fmt::Debug for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authority").field("issued", &self.issued_count()).finish()
    }
}

impl SniResolver {
    pub fn new(authority: Arc<Authority>, fallback_name: impl Into<String>) -> Self {
        Self { authority, fallback_name: fallback_name.into(), cache: Mutex::new(HashMap::new()) }
    }

    pub fn server_config(authority: Arc<Authority>, fallback_name: &str) -> Arc<ServerConfig> {
        let resolver = Arc::new(Self::new(authority, fallback_name));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("ring provider supports the default protocol versions")
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        Arc::new(config)
    }

    fn certified(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        if let Some(found) = self.cache.lock().ok()?.get(name) {
            return Some(found.clone());
        }
        let issued = self.authority.issue(name).ok()?;
        let certs = pem_certificates(&issued.certificate_pem)?;
        let key = pem_private_key(&issued.key_pem)?;
        let provider = rustls::crypto::ring::default_provider();
        let signing = provider.key_provider.load_private_key(key).ok()?;
        let certified = Arc::new(CertifiedKey::new(certs, signing));
        self.cache.lock().ok()?.insert(name.to_string(), certified.clone());
        Some(certified)
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = client_hello.server_name().unwrap_or(&self.fallback_name).to_string();
        self.certified(&name)
    }
}

fn pem_certificates(pem: &str) -> Option<Vec<CertificateDer<'static>>> {
    let mut out = Vec::new();
    for block in pem.split("-----BEGIN CERTIFICATE-----").skip(1) {
        let body = block.split("-----END CERTIFICATE-----").next()?;
        out.push(CertificateDer::from(base64_decode(body)?));
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn pem_private_key(pem: &str) -> Option<PrivateKeyDer<'static>> {
    let body = pem
        .split("-----BEGIN PRIVATE KEY-----")
        .nth(1)?
        .split("-----END PRIVATE KEY-----")
        .next()?;
    let der = base64_decode(body)?;
    PrivateKeyDer::try_from(der).ok()
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let table = |c: u8| -> Option<u8> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    };
    let mut bits = 0u32;
    let mut count = 0u8;
    let mut out = Vec::new();
    for byte in input.bytes() {
        if byte == b'=' {
            break;
        }
        let Some(value) = table(byte) else { continue };
        bits = (bits << 6) | value as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_minted_certificate_loads_into_rustls() {
        let authority = Arc::new(Authority::generate("Canopy Root").unwrap());
        let resolver = SniResolver::new(authority, "canopy.local");
        assert!(resolver.certified("gate.example").is_some());
    }

    #[test]
    fn the_same_name_is_resolved_from_cache() {
        let authority = Arc::new(Authority::generate("Canopy Root").unwrap());
        let resolver = SniResolver::new(authority, "canopy.local");
        let first = resolver.certified("gate.example").unwrap();
        let second = resolver.certified("gate.example").unwrap();
        assert!(Arc::ptr_eq(&first, &second));
    }

    #[test]
    fn base64_handles_padding_and_newlines() {
        let decoded = base64_decode("TWFu\nTWE=").unwrap();
        assert_eq!(&decoded[0..3], b"Man");
    }
}
