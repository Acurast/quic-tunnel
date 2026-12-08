use log::info;
use sha2::{Digest, Sha256};
use tls_parser::{
    TlsExtension, TlsMessage, TlsMessageHandshake, parse_tls_extensions, parse_tls_plaintext,
};
use tunnel_common::CUSTOM_DATA_EXT_OID_STR;

use crate::{Agent, AgentMap};

pub(crate) async fn register(
    agents: &AgentMap,
    id: String,
    agent: Agent,
    done: impl std::future::Future<Output = ()> + Send + 'static,
) {
    let uid: u64 = rand::random();
    info!("LINK ADD: {} (uid: {})", id, uid);
    agents.entry(id.clone()).or_default().push(uid, agent);

    let agents = agents.clone();
    tokio::spawn(async move {
        done.await;
        info!("LINK REMOVE: {} (uid: {})", id, uid);
        if let Some(mut pool) = agents.get_mut(&id) {
            pool.remove(uid);
        }
        agents.remove_if(&id, |_, pool| pool.is_empty());
    });
}

/// The form every hostname is stored and compared in: DNS names are
/// case-insensitive and may end with the root dot.
pub(crate) fn normalize_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

pub(crate) fn allowed_suffix(domain: &str, suffixes: &[String]) -> bool {
    if suffixes.is_empty() {
        return true;
    }
    suffixes
        .iter()
        .any(|s| domain.ends_with(&format!(".{}", s)))
}

/// Derives a client_id from a SEC1-compressed P-256 public key (33 bytes),
/// matching the Acurast on-chain `ecdsa::Public` encoding.
pub(crate) fn id_from_pubkey(pubkey_sec1_compressed: &[u8]) -> String {
    hex::encode(&Sha256::digest(pubkey_sec1_compressed)[0..8])
}

/// Recovers the identity public key from a 65-byte `r || s || v` P-256 signature
/// over the announced domain. Returns `Some(pubkey_sec1_compressed)` (33 bytes)
/// when the recovered key's id hashes to the first label of `domain`.
pub(crate) fn recover_identity_pubkey(domain: &str, sig_recoverable: &[u8]) -> Option<Vec<u8>> {
    use p256::ecdsa::{RecoveryId, Signature, VerifyingKey};
    let (sig, v) = match sig_recoverable {
        [sig @ .., v] if sig.len() == 64 => (Signature::from_slice(sig).ok()?, *v),
        _ => return None,
    };
    let vk =
        VerifyingKey::recover_from_msg(domain.as_bytes(), &sig, RecoveryId::from_byte(v)?).ok()?;
    // Compress to match the client-side client_id derivation (33-byte SEC1).
    let ep = vk.to_sec1_point(true);
    let pubkey = ep.as_bytes();
    let id_target = domain.split('.').next()?;
    if id_from_pubkey(pubkey) == id_target {
        Some(pubkey.to_vec())
    } else {
        None
    }
}

pub(crate) fn pubkey_from_cert(cert_der: &[u8]) -> Option<Vec<u8>> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der).ok()?;
    Some(cert.public_key().subject_public_key.data.to_vec())
}

pub(crate) fn custom_data_from_cert(cert_der: &[u8]) -> Option<Vec<u8>> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der).ok()?;
    for ext in cert.extensions() {
        if ext.oid.to_id_string() == CUSTOM_DATA_EXT_OID_STR {
            // ext.value is the DER-encoded ASN.1 value (an OCTET STRING wrapping the raw bytes)
            return yasna::parse_der(ext.value, |reader| reader.read_bytes()).ok();
        }
    }
    None
}

/// Computes the expected DNS TXT value: `base64(sha256(deployment_source || host))`.
pub(crate) fn compute_txt_expected(deployment_source: &[u8], host: &str) -> String {
    use base64::{Engine, engine::general_purpose};
    let digest = Sha256::digest([deployment_source, host.as_bytes()].concat());
    general_purpose::STANDARD.encode(digest)
}

/// Deployment source representing "open to all": 64 zero bytes. A domain whose
/// `_acu` TXT zone contains exactly this one marker authorizes any deployment.
pub(crate) const ZERO_DEPLOYMENT_SOURCE: [u8; 64] = [0u8; 64];

/// Decides whether the collected `_acu.<host>` TXT values authorize
/// `deployment_source`: a lone `base64(sha256([0;64] || host))` authorizes any
/// source, otherwise some value must equal `base64(sha256(source || host))`.
pub(crate) fn txt_authorizes(values: &[&[u8]], deployment_source: &[u8], host: &str) -> bool {
    let open = compute_txt_expected(&ZERO_DEPLOYMENT_SOURCE, host);
    if values.len() == 1 && values[0] == open.as_bytes() {
        return true;
    }
    let expected = compute_txt_expected(deployment_source, host);
    values.iter().any(|v| *v == expected.as_bytes())
}

/// ACME TLS-ALPN-01 challenge clients advertise this ALPN protocol id (RFC 8737).
const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// Parse a ClientHello and return its SNI together with whether the connection
/// is an ACME TLS-ALPN-01 challenge (ALPN list contains `acme-tls/1`). Returns
/// `None` when there is no SNI.
pub(crate) fn extract_sni_alpn(data: &[u8]) -> Option<(&str, bool)> {
    let (_, plaintext) = parse_tls_plaintext(data).ok()?;
    let hello = match plaintext.msg.first()? {
        TlsMessage::Handshake(TlsMessageHandshake::ClientHello(h)) => h,
        _ => return None,
    };
    let (_, extensions) = parse_tls_extensions(hello.ext?).ok()?;
    let mut sni = None;
    let mut is_acme = false;
    for ext in &extensions {
        match ext {
            TlsExtension::SNI(names) => {
                sni = names
                    .first()
                    .and_then(|(_, name)| std::str::from_utf8(name).ok());
            }
            TlsExtension::ALPN(protos) => {
                is_acme = protos.iter().any(|p| *p == ACME_TLS_ALPN);
            }
            _ => {}
        }
    }
    sni.map(|s| (s, is_acme))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "example.com";

    #[test]
    fn test_compute_txt_expected() {
        let hex_source = "9a1a0c52c2d7f23820caa7757acf049e07fcb68015919638feece41a4b0ee538";
        let source = hex::decode(hex_source).expect("Can decode hex");
        let value = compute_txt_expected(source.as_slice(), HOST);
        println!("TXT Value: {value}")
    }

    fn open_marker() -> String {
        compute_txt_expected(&ZERO_DEPLOYMENT_SOURCE, HOST)
    }

    #[test]
    fn open_marker_alone_authorizes_any_source() {
        let open = open_marker();
        let values: &[&[u8]] = &[open.as_bytes()];
        // An arbitrary, non-zero deployment source is admitted.
        assert!(txt_authorizes(values, &[7u8; 64], HOST));
        assert!(txt_authorizes(values, b"some-other-source", HOST));
    }

    #[test]
    fn open_marker_with_extra_entry_falls_back_to_per_source() {
        let source = [7u8; 64];
        let open = open_marker();
        let source_val = compute_txt_expected(&source, HOST);
        // open marker + unrelated record: not the exactly-one-open case.
        let values: &[&[u8]] = &[open.as_bytes(), b"unrelated"];
        assert!(!txt_authorizes(values, &source, HOST));
        // ...but a matching per-source value among them is still accepted.
        let values: &[&[u8]] = &[open.as_bytes(), source_val.as_bytes()];
        assert!(txt_authorizes(values, &source, HOST));
    }

    #[test]
    fn single_per_source_value_matches_only_that_source() {
        let source = [7u8; 64];
        let source_val = compute_txt_expected(&source, HOST);
        let values: &[&[u8]] = &[source_val.as_bytes()];
        assert!(txt_authorizes(values, &source, HOST));
        assert!(!txt_authorizes(values, &[9u8; 64], HOST));
    }

    #[test]
    fn empty_values_deny() {
        assert!(!txt_authorizes(&[], &[7u8; 64], HOST));
    }
}
