use rcgen::{
    Certificate, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose,
};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("certificate generation failed: {0}")]
    Generate(#[from] rcgen::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("the authority lock was poisoned")]
    Poisoned,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issued {
    pub certificate_pem: String,
    pub key_pem: String,
}

pub struct Authority {
    root: Certificate,
    root_key: KeyPair,
    root_pem: String,
    root_key_pem: String,
    cache: Mutex<HashMap<String, Issued>>,
}

impl Authority {
    pub fn generate(common_name: &str) -> Result<Self, TlsError> {
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, common_name);
        name.push(DnType::OrganizationName, "Canopy");
        params.distinguished_name = name;
        params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate()?;
        let certificate = params.self_signed(&key)?;
        let root_pem = certificate.pem();
        let root_key_pem = key.serialize_pem();
        Ok(Self {
            root: certificate,
            root_key: key,
            root_pem,
            root_key_pem,
            cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn root_certificate_pem(&self) -> &str {
        &self.root_pem
    }

    pub fn root_key_pem(&self) -> &str {
        &self.root_key_pem
    }

    pub fn write_root(&self, path: impl AsRef<Path>) -> Result<(), TlsError> {
        std::fs::write(path, self.root_pem.as_bytes())?;
        Ok(())
    }

    pub fn issue(&self, server_name: &str) -> Result<Issued, TlsError> {
        if let Some(found) = self.cache.lock().map_err(|_| TlsError::Poisoned)?.get(server_name) {
            return Ok(found.clone());
        }
        let mut params = CertificateParams::new(vec![server_name.to_string()])?;
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, server_name);
        params.distinguished_name = name;
        let key = KeyPair::generate()?;
        let certificate = params.signed_by(&key, &self.root, &self.root_key)?;
        let issued = Issued { certificate_pem: certificate.pem(), key_pem: key.serialize_pem() };
        self.cache
            .lock()
            .map_err(|_| TlsError::Poisoned)?
            .insert(server_name.to_string(), issued.clone());
        Ok(issued)
    }

    pub fn issued_count(&self) -> usize {
        self.cache.lock().map(|cache| cache.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_root_and_a_leaf_are_produced() {
        let authority = Authority::generate("Canopy Root").unwrap();
        assert!(authority.root_certificate_pem().starts_with("-----BEGIN CERTIFICATE-----"));
        let issued = authority.issue("gate.example").unwrap();
        assert!(issued.certificate_pem.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(issued.key_pem.contains("PRIVATE KEY"));
    }

    #[test]
    fn the_same_name_is_minted_once() {
        let authority = Authority::generate("Canopy Root").unwrap();
        let first = authority.issue("gate.example").unwrap();
        let second = authority.issue("gate.example").unwrap();
        assert_eq!(first, second);
        assert_eq!(authority.issued_count(), 1);
    }
}
