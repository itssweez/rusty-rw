use std::env;
use std::fmt::Write;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use rsa::PublicKey;
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use serde::Deserialize;
use serde_json::Value;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::pki_types::{
    CertificateDer, PrivateKeyDer, SubjectPublicKeyInfoDer, UnixTime, pem::PemObject,
};
use tokio_rustls::rustls::server::WebPkiClientVerifier;
use tokio_rustls::rustls::sign::{CertifiedKey, SingleCertAndKey};
use tokio_rustls::rustls::{RootCertStore, ServerConfig, version::TLS13};
use webpki::EndEntityCert;
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode, asn1::AnyRef};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Secret {
    ca_cert_pem: String,
    node_cert_pem: String,
    node_key_pem: String,
    jwt_public_key: String,
}

pub struct Auth {
    pub acceptor: TlsAcceptor,
    jwt: VerifyingKey<rsa::sha2::Sha256>,
    sni: Option<String>,
}

impl Auth {
    pub fn load() -> Result<Self> {
        let secret = env::var("SECRET_KEY").map_err(|_| anyhow!("missing SECRET_KEY"))?;
        let verify_sni = match env::var("SNI_VERIFICATION").as_deref() {
            Ok("true") => true,
            Ok("false" | "") | Err(env::VarError::NotPresent) => false,
            _ => bail!("SNI_VERIFICATION must be true or false"),
        };
        // A parser error can quote the offending input, including a private key.
        Self::from_secret(&secret, verify_sni).map_err(|_| anyhow!("invalid SECRET_KEY"))
    }

    fn from_secret(encoded: &str, verify_sni: bool) -> Result<Self> {
        // Environment values can include literal double quotes.
        let encoded = encoded.trim();
        let encoded = encoded
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(encoded);
        let secret: Secret = serde_json::from_slice(&STANDARD.decode(encoded)?)?;
        let ca: CertificateDer<'static> = pem(&secret.ca_cert_pem)?;
        let node: CertificateDer<'static> = pem(&secret.node_cert_pem)?;
        let key: PrivateKeyDer<'static> = pem(&secret.node_key_pem)?;
        let public: SubjectPublicKeyInfoDer<'static> = pem(&secret.jwt_public_key)?;
        let jwt = VerifyingKey::new(
            PublicKey::from_public_key_der(public.as_ref())
                .ok()
                .context("JWT public key")?,
        );
        let sni = verify_sni.then(|| derive_sni(&public, &ca));

        let provider = Arc::new(core_crypto::provider());
        let algorithms = provider.signature_verification_algorithms;
        let now = UnixTime::now();
        check_ca(&ca, now)?;
        let mut roots = RootCertStore::empty();
        roots.add(ca)?;
        let leaf = EndEntityCert::try_from(&node)?;
        leaf.verify_for_usage(
            algorithms.all,
            &roots.roots,
            &[],
            now,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )?;

        // core-crypto signing keys don't expose SPKI, so rustls skips keys_match.
        let key = provider.key_provider.load_private_key(key)?;
        let signer = key
            .choose_scheme(&algorithms.supported_schemes())
            .context("node key")?;
        let challenge = b"rusty node key check";
        let signature = signer.sign(challenge)?;
        ensure!(algorithms.mapping.iter().any(|(scheme, algs)| {
            *scheme == signer.scheme()
                && algs
                    .iter()
                    .any(|alg| leaf.verify_signature(*alg, challenge, &signature).is_ok())
        }));
        let certified = CertifiedKey::new(vec![node], key);
        let clients =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()?;
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])?
            .with_client_cert_verifier(clients)
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(config)),
            jwt,
            sni,
        })
    }

    pub fn valid_sni(&self, name: Option<&str>) -> bool {
        self.sni.as_ref().is_none_or(|expected| {
            name.is_some_and(|got| bool::from(expected.as_bytes().ct_eq(got.as_bytes())))
        })
    }

    pub fn authorized(&self, authorization: &str) -> bool {
        let Some((scheme, token)) = authorization.split_once(' ') else {
            return false;
        };
        scheme.eq_ignore_ascii_case("Bearer") && self.verify_jwt(token.trim()).is_some()
    }

    fn verify_jwt(&self, token: &str) -> Option<()> {
        let (signed, signature) = token.rsplit_once('.')?;
        let (header, claims) = signed.split_once('.')?;
        let decode =
            |s: &str| serde_json::from_slice::<Value>(&URL_SAFE_NO_PAD.decode(s).ok()?).ok();
        if decode(header)?["alg"] != "RS256" {
            return None;
        }
        let bytes = URL_SAFE_NO_PAD.decode(signature).ok()?;
        let signature = Signature::try_from(bytes.as_slice()).ok()?;
        self.jwt.verify(signed.as_bytes(), &signature).ok()?;
        let claims = decode(claims)?;
        let claims = claims.as_object()?;
        let now = UnixTime::now().as_secs();
        if let Some(exp) = claims.get("exp")
            && now >= exp.as_u64()?
        {
            return None;
        }
        if let Some(nbf) = claims.get("nbf")
            && now < nbf.as_u64()?
        {
            return None;
        }
        Some(())
    }
}

fn pem<T: PemObject>(input: &str) -> Result<T> {
    let (label, body) = input
        .trim()
        .strip_prefix("-----BEGIN ")
        .and_then(|pem| pem.split_once("-----"))
        .context("PEM header")?;
    let normalized = format!("-----BEGIN {label}-----\n{body}")
        .replace("\\n", "\n")
        .replace("-----END ", "\n-----END ");
    Ok(T::from_pem_slice(normalized.as_bytes())?)
}

// Trust anchors are exempt from WebPKI chain time and self-signature checks.
fn check_ca(ca: &CertificateDer<'_>, now: UnixTime) -> Result<()> {
    let cert = Certificate::from_der(ca.as_ref())?;
    let validity = &cert.tbs_certificate.validity;
    ensure!(validity.not_before.to_unix_duration().as_secs() <= now.as_secs());
    ensure!(validity.not_after.to_unix_duration().as_secs() >= now.as_secs());
    ensure!(cert.tbs_certificate.signature == cert.signature_algorithm);
    let algorithm = cert.signature_algorithm.to_der()?;
    let id = AnyRef::from_der(&algorithm)?.value();
    let data = cert.tbs_certificate.to_der()?;
    let signature = cert.signature.as_bytes().context("CA signature")?;
    let issuer = EndEntityCert::try_from(ca)?;
    ensure!(core_crypto::verify::ALGORITHMS.all.iter().any(|alg| {
        alg.signature_alg_id().as_ref() == id
            && issuer.verify_signature(*alg, &data, signature).is_ok()
    }));
    Ok(())
}

fn derive_sni(jwt: &[u8], ca: &[u8]) -> String {
    let mut input = STANDARD.encode(jwt);
    STANDARD.encode_string(ca, &mut input);
    let mut bytes = [0; 22];
    Hkdf::<Sha256>::new(None, input.as_bytes())
        .expand(b"rw-v1", &mut bytes)
        .expect("22 bytes fit HKDF-SHA256");
    let mut name = String::new();
    for byte in &bytes[..21] {
        write!(name, "{byte:02x}").unwrap();
    }
    name.insert(32, '.');
    name.push('.');
    name.push_str(["com", "net", "org", "io", "dev", "app"][bytes[21] as usize % 6]);
    name
}
