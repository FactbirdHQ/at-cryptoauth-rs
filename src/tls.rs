//! TLS integration with embedded-tls via ATECC608 hardware verification.
//!
//! Provides [`AteccProvider`] implementing [`embedded_tls::CryptoProvider`] with
//! hardware-backed ECDSA verification and signing through the ATECC608 secure element.
//!
//! Server chain validation: every signature is ECDSA P-256 with SHA-256 and is
//! verified in the ATECC608, up to one of the configured trust anchors. Issuers
//! must be CA certificates (basicConstraints, pathLenConstraint, keyUsage), the
//! leaf must not be one, and the hostname is matched against the leaf's DNS
//! SANs (CN only when it has none). Certificate validity periods are NOT
//! checked: this driver has no trusted clock.

use crate::AtCaClient;
use crate::cert::compressed::CertificateDefinition;
use crate::command::{Digest, PublicKey};
use crate::memory::Slot;

use der::asn1::{
    AnyRef, BitStringRef, GeneralizedTime, IntRef, ObjectIdentifier, OctetStringRef, SequenceOf,
    SetOf, UtcTime,
};
use der::{Choice, Decode, Enumerated, Header, Reader, Sequence, SliceReader, ValueOrd};
use embassy_sync::blocking_mutex::raw::RawMutex;
use embedded_tls::{
    Aes128GcmSha256, Certificate, CertificateEntryRef, CertificateRef, CertificateVerifyRef,
    NoVerify, SignatureScheme, TlsError, TlsVerifier,
};
use heapless::Vec;
use p256::ecdsa::Signature;
use sha2::Digest as _;

use core::cmp::Ordering;

// ---------------------------------------------------------------------------
// X.509 DER parsing types (local copy — embedded-tls's are private/feature-gated)
// ---------------------------------------------------------------------------

const COMMON_NAME_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const KEY_USAGE_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const SUBJECT_ALT_NAME_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const BASIC_CONSTRAINTS_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");

const ECDSA_SHA256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");

/// keyCertSign is bit 5 of the KeyUsage BIT STRING (RFC 5280 4.2.1.3), counted from the MSB.
const KEY_CERT_SIGN_MASK: u8 = 0x80 >> 5;

/// dNSName GeneralName: context-specific, primitive, tag number 2.
const DNS_NAME_TAG: u8 = 0x82;

#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord, Sequence, ValueOrd)]
struct AlgorithmIdentifier<'a> {
    oid: ObjectIdentifier,
    parameters: Option<AnyRef<'a>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Copy, Enumerated)]
#[asn1(type = "INTEGER")]
#[repr(u8)]
enum Version {
    #[default]
    V1 = 0,
    V2 = 1,
    V3 = 2,
}

impl ValueOrd for Version {
    fn value_cmp(&self, other: &Self) -> der::Result<Ordering> {
        (*self as u8).value_cmp(&(*other as u8))
    }
}

#[derive(Debug, Choice, ValueOrd)]
enum Time {
    #[asn1(type = "UTCTime")]
    UtcTime(UtcTime),
    #[asn1(type = "GeneralizedTime")]
    GeneralTime(GeneralizedTime),
}

#[derive(Debug, Sequence, ValueOrd)]
struct Validity {
    not_before: Time,
    not_after: Time,
}

#[derive(Debug, Sequence, ValueOrd)]
struct AttributeTypeAndValue<'a> {
    oid: ObjectIdentifier,
    value: AnyRef<'a>,
}

#[derive(Debug, Sequence, ValueOrd)]
struct SubjectPublicKeyInfoRef<'a> {
    algorithm: AlgorithmIdentifier<'a>,
    public_key: BitStringRef<'a>,
}

#[derive(Debug, Sequence, ValueOrd)]
struct TbsCertificate<'a> {
    #[asn1(context_specific = "0", default = "Default::default")]
    version: Version,

    serial_number: IntRef<'a>,
    signature: AlgorithmIdentifier<'a>,
    issuer: SequenceOf<SetOf<AttributeTypeAndValue<'a>, 1>, 7>,

    validity: Validity,
    subject: SequenceOf<SetOf<AttributeTypeAndValue<'a>, 1>, 7>,
    subject_public_key_info: SubjectPublicKeyInfoRef<'a>,

    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
    issuer_unique_id: Option<BitStringRef<'a>>,

    #[asn1(context_specific = "2", tag_mode = "IMPLICIT", optional = "true")]
    subject_unique_id: Option<BitStringRef<'a>>,

    /// The `SEQUENCE OF Extension`, walked lazily by [`find_extension`] so the
    /// number of extensions is not capped by a fixed-size container.
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    extensions: Option<AnyRef<'a>>,
}

#[derive(Sequence, ValueOrd)]
struct DecodedCertificate<'a> {
    tbs_certificate: TbsCertificate<'a>,
    signature_algorithm: AlgorithmIdentifier<'a>,
    signature: BitStringRef<'a>,
}

#[derive(Sequence)]
struct Extension<'a> {
    extn_id: ObjectIdentifier,
    #[asn1(default = "Default::default")]
    critical: bool,
    extn_value: OctetStringRef<'a>,
}

/// BasicConstraints extension value (RFC 5280 4.2.1.9).
#[derive(Sequence)]
struct BasicConstraints {
    #[asn1(default = "Default::default")]
    ca: bool,
    path_len_constraint: Option<u32>,
}

/// Extract the TBS (to-be-signed) portion as raw TLV bytes from a DER certificate.
fn get_certificate_tlv_bytes(input: &[u8]) -> Result<&[u8], TlsError> {
    let mut reader = SliceReader::new(input).map_err(|_| TlsError::DecodeError)?;
    let top_header = der::Header::decode(&mut reader).map_err(|_| TlsError::DecodeError)?;
    top_header
        .tag
        .assert_eq(der::Tag::Sequence)
        .map_err(|_| TlsError::DecodeError)?;

    reader.tlv_bytes().map_err(|_| TlsError::DecodeError)
}

/// Extract the Common Name from a certificate's subject field.
fn extract_common_name<'a>(
    subject: &SequenceOf<SetOf<AttributeTypeAndValue<'a>, 1>, 7>,
) -> Option<&'a [u8]> {
    subject.iter().find_map(|elems| {
        elems
            .get(0)
            .filter(|attr| attr.oid == COMMON_NAME_OID)
            .map(|attr| attr.value.value())
    })
}

/// The DER value of extension `oid`, or `None` when the certificate has none.
fn find_extension<'a>(
    tbs: &TbsCertificate<'a>,
    oid: ObjectIdentifier,
) -> Result<Option<&'a [u8]>, TlsError> {
    let Some(extensions) = &tbs.extensions else {
        return Ok(None);
    };
    let mut reader = SliceReader::new(extensions.value()).map_err(|_| TlsError::DecodeError)?;
    while !reader.is_finished() {
        let ext = Extension::decode(&mut reader).map_err(|_| TlsError::DecodeError)?;
        if ext.extn_id == oid {
            return Ok(Some(ext.extn_value.as_bytes()));
        }
    }
    Ok(None)
}

fn basic_constraints(tbs: &TbsCertificate<'_>) -> Result<Option<BasicConstraints>, TlsError> {
    find_extension(tbs, BASIC_CONSTRAINTS_OID)?
        .map(|value| BasicConstraints::from_der(value).map_err(|_| TlsError::DecodeError))
        .transpose()
}

/// Whether KeyUsage permits keyCertSign; `None` when there is no KeyUsage
/// extension, which places no restriction.
fn key_usage_allows_cert_sign(tbs: &TbsCertificate<'_>) -> Result<Option<bool>, TlsError> {
    find_extension(tbs, KEY_USAGE_OID)?
        .map(|value| {
            let bits = BitStringRef::from_der(value).map_err(|_| TlsError::DecodeError)?;
            Ok(bits
                .raw_bytes()
                .first()
                .is_some_and(|b| b & KEY_CERT_SIGN_MASK != 0))
        })
        .transpose()
}

/// Call `f` with each dNSName of the SubjectAltName extension until it returns
/// true. Returns `Ok(None)` when the certificate has no dNSName at all.
fn any_dns_san(
    tbs: &TbsCertificate<'_>,
    mut f: impl FnMut(&[u8]) -> bool,
) -> Result<Option<bool>, TlsError> {
    let Some(value) = find_extension(tbs, SUBJECT_ALT_NAME_OID)? else {
        return Ok(None);
    };
    let decode = |_| TlsError::DecodeError;
    let mut outer = SliceReader::new(value).map_err(decode)?;
    let header = Header::decode(&mut outer).map_err(decode)?;
    header.tag.assert_eq(der::Tag::Sequence).map_err(decode)?;
    let mut names =
        SliceReader::new(outer.read_slice(header.length).map_err(decode)?).map_err(decode)?;

    let mut seen_dns_name = false;
    while !names.is_finished() {
        let tag = names.peek_byte().ok_or(TlsError::DecodeError)?;
        let header = Header::decode(&mut names).map_err(decode)?;
        let name = names.read_slice(header.length).map_err(decode)?;
        if tag == DNS_NAME_TAG {
            seen_dns_name = true;
            if f(name) {
                return Ok(Some(true));
            }
        }
    }
    Ok(seen_dns_name.then_some(false))
}

/// Match `host` against a certificate name, ASCII case-insensitively. A
/// leading `*.` matches exactly one non-empty label, and needs at least two
/// labels after it.
fn hostname_matches(pattern: &[u8], host: &str) -> bool {
    let host = host.as_bytes();
    match pattern.strip_prefix(b"*.") {
        Some(suffix) => {
            if !suffix.contains(&b'.') {
                return false;
            }
            match host.iter().position(|&b| b == b'.') {
                Some(dot) if dot > 0 => host[dot + 1..].eq_ignore_ascii_case(suffix),
                _ => false,
            }
        }
        None => pattern.eq_ignore_ascii_case(host),
    }
}

/// Convert a SEC1 uncompressed public key (65 bytes, 0x04 prefix) to raw X||Y (64 bytes).
fn sec1_to_raw_pubkey(sec1: &[u8]) -> Result<PublicKey, TlsError> {
    if sec1.len() != 65 || sec1[0] != 0x04 {
        return Err(TlsError::DecodeError);
    }
    PublicKey::try_from(&sec1[1..]).map_err(|_| TlsError::DecodeError)
}

fn subject_public_key(cert: &DecodedCertificate<'_>) -> Result<PublicKey, TlsError> {
    let spki_bytes = cert
        .tbs_certificate
        .subject_public_key_info
        .public_key
        .as_bytes()
        .ok_or(TlsError::DecodeError)?;
    sec1_to_raw_pubkey(spki_bytes)
}

fn x509<'a>(entry: &CertificateEntryRef<'a>) -> Result<&'a [u8], TlsError> {
    match entry {
        CertificateEntryRef::X509(der) => Ok(der),
        _ => Err(TlsError::DecodeError),
    }
}

// ---------------------------------------------------------------------------
// Chain validation
// ---------------------------------------------------------------------------

/// Verifies an ECDSA P-256 signature over a SHA-256 digest.
type VerifyFn<'f> = dyn FnMut(&Digest, &Signature, &PublicKey) -> Result<(), TlsError> + 'f;

/// Validate `chain` (leaf first, as sent by the server) up to `anchor` and
/// return the leaf's public key.
fn verify_chain(
    anchor: &PublicKey,
    chain: &[CertificateEntryRef<'_>],
    host: Option<&str>,
    verify: &mut VerifyFn<'_>,
) -> Result<PublicKey, TlsError> {
    // RFC 8446 4.4.2 lets the server send the root. The copy it sends may be
    // cross-signed by a different root with a different algorithm (Amazon Root
    // CA 3 arrives RSA-signed by Starfield), so it cannot be verified like the
    // rest of the chain. The anchor is trusted by its key: drop copies of it
    // from the top of the chain.
    let is_anchor = |entry: &CertificateEntryRef<'_>| -> Result<bool, TlsError> {
        let cert = DecodedCertificate::from_der(x509(entry)?).map_err(|_| TlsError::DecodeError)?;
        Ok(subject_public_key(&cert).is_ok_and(|key| key.as_ref() == anchor.as_ref()))
    };
    let mut len = chain.len();
    while len > 0 && is_anchor(&chain[len - 1])? {
        len -= 1;
    }
    if len == 0 {
        return Err(TlsError::InvalidCertificate);
    }

    let mut issuer_key = *anchor;
    for i in (0..len).rev() {
        let der = x509(&chain[i])?;
        let cert = DecodedCertificate::from_der(der).map_err(|_| TlsError::DecodeError)?;

        if cert.signature_algorithm.oid != ECDSA_SHA256_OID {
            return Err(TlsError::InvalidSignatureScheme);
        }
        let hash = sha2::Sha256::digest(get_certificate_tlv_bytes(der)?);
        let digest = Digest::try_from(hash.as_slice()).map_err(|_| TlsError::CryptoError)?;
        let sig_bytes = cert.signature.as_bytes().ok_or(TlsError::DecodeError)?;
        let signature = Signature::from_der(sig_bytes).map_err(|_| TlsError::InvalidSignature)?;
        verify(&digest, &signature, &issuer_key)?;

        let key = subject_public_key(&cert)?;
        if i == 0 {
            check_end_entity(&cert.tbs_certificate, host)?;
            return Ok(key);
        }
        // Certificate `i` issues certificate `i - 1`, with `i - 1` intermediates below it.
        check_issuer(&cert.tbs_certificate, i - 1)?;
        issuer_key = key;
    }
    unreachable!("the loop returns at i == 0")
}

/// [`verify_chain`] against each anchor in turn; the first that validates wins.
fn verify_chain_any(
    anchors: impl IntoIterator<Item = PublicKey>,
    chain: &[CertificateEntryRef<'_>],
    host: Option<&str>,
    verify: &mut VerifyFn<'_>,
) -> Result<PublicKey, TlsError> {
    let mut result = Err(TlsError::InvalidCertificate);
    for anchor in anchors {
        result = verify_chain(&anchor, chain, host, verify);
        if result.is_ok() {
            break;
        }
    }
    result
}

fn check_issuer(tbs: &TbsCertificate<'_>, intermediates_below: usize) -> Result<(), TlsError> {
    let Some(constraints) = basic_constraints(tbs)?.filter(|c| c.ca) else {
        return Err(TlsError::InvalidCertificate);
    };
    if constraints
        .path_len_constraint
        .is_some_and(|max| intermediates_below > max as usize)
    {
        return Err(TlsError::InvalidCertificate);
    }
    if key_usage_allows_cert_sign(tbs)? == Some(false) {
        return Err(TlsError::InvalidCertificate);
    }
    Ok(())
}

fn check_end_entity(tbs: &TbsCertificate<'_>, host: Option<&str>) -> Result<(), TlsError> {
    if basic_constraints(tbs)?.is_some_and(|c| c.ca) {
        return Err(TlsError::InvalidCertificate);
    }
    let Some(host) = host else {
        return Ok(());
    };
    // RFC 6125 6.4.4: the CN is only consulted when there is no DNS SAN.
    let matched = match any_dns_san(tbs, |name| hostname_matches(name, host))? {
        Some(matched) => matched,
        None => extract_common_name(&tbs.subject).is_some_and(|cn| hostname_matches(cn, host)),
    };
    if !matched {
        return Err(TlsError::InvalidCertificate);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Flexible certificate and CA key sources
// ---------------------------------------------------------------------------

/// Source for the client certificate presented during mutual TLS.
pub enum CertSource<'a> {
    /// Pre-built DER-encoded X.509 certificate.
    Der(&'a [u8]),
    /// Compressed certificate reconstructed from ATECC608 at handshake time.
    Compressed(CertificateDefinition<'a>),
    /// Certificate loaded on-demand via a loader function.
    /// The function receives a buffer and returns the number of DER bytes
    /// written, or `None` on failure.
    Lazy(fn(&mut [u8]) -> Option<usize>),
}

impl<'a> From<&'a [u8]> for CertSource<'a> {
    fn from(der: &'a [u8]) -> Self {
        Self::Der(der)
    }
}

impl<'a> From<CertificateDefinition<'a>> for CertSource<'a> {
    fn from(def: CertificateDefinition<'a>) -> Self {
        Self::Compressed(def)
    }
}

impl From<fn(&mut [u8]) -> Option<usize>> for CertSource<'_> {
    fn from(loader: fn(&mut [u8]) -> Option<usize>) -> Self {
        Self::Lazy(loader)
    }
}

/// A P-256 public key the server chain may lead to.
#[derive(Clone, Copy, Debug)]
pub enum TrustAnchor {
    /// Raw 64-byte X||Y public key (provided directly or extracted from DER).
    Key(PublicKey),
    /// Public key read from an ATECC slot at verification time.
    Stored(Slot),
}

impl TrustAnchor {
    /// Parse a DER-encoded X.509 certificate and take its subject public key.
    pub fn from_certificate_der(der: &[u8]) -> Result<Self, TlsError> {
        let cert = DecodedCertificate::from_der(der).map_err(|_| TlsError::DecodeError)?;
        Ok(Self::Key(subject_public_key(&cert)?))
    }
}

/// The trust anchors used to verify the server certificate chain.
pub enum RootCaSource<'a> {
    Single(TrustAnchor),
    /// Accept a chain leading to any of these, e.g. while servers move between roots.
    AnyOf(&'a [TrustAnchor]),
}

impl RootCaSource<'_> {
    fn anchors(&self) -> &[TrustAnchor] {
        match self {
            Self::Single(anchor) => core::slice::from_ref(anchor),
            Self::AnyOf(anchors) => anchors,
        }
    }
}

impl From<TrustAnchor> for RootCaSource<'_> {
    fn from(anchor: TrustAnchor) -> Self {
        Self::Single(anchor)
    }
}

impl From<PublicKey> for RootCaSource<'_> {
    fn from(key: PublicKey) -> Self {
        Self::Single(TrustAnchor::Key(key))
    }
}

impl From<Slot> for RootCaSource<'_> {
    fn from(slot: Slot) -> Self {
        Self::Single(TrustAnchor::Stored(slot))
    }
}

impl<'a> From<&'a [TrustAnchor]> for RootCaSource<'a> {
    fn from(anchors: &'a [TrustAnchor]) -> Self {
        Self::AnyOf(anchors)
    }
}

impl TryFrom<&[u8]> for RootCaSource<'_> {
    type Error = TlsError;

    /// Parse a DER-encoded X.509 certificate and trust its subject public key.
    fn try_from(der: &[u8]) -> Result<Self, TlsError> {
        Ok(Self::Single(TrustAnchor::from_certificate_der(der)?))
    }
}

// ---------------------------------------------------------------------------
// AteccVerifier
// ---------------------------------------------------------------------------

pub struct AteccVerifier<'a, M: RawMutex, PHY> {
    atca: &'a AtCaClient<M, PHY>,
    ca_pubkey_source: RootCaSource<'a>,
    host: Option<heapless::String<64>>,
    certificate_transcript: Option<[u8; 32]>,
    server_public_key: Option<PublicKey>,
}

impl<'a, M: RawMutex, PHY> AteccVerifier<'a, M, PHY> {
    fn new(atca: &'a AtCaClient<M, PHY>, ca_pubkey_source: impl Into<RootCaSource<'a>>) -> Self {
        Self {
            atca,
            ca_pubkey_source: ca_pubkey_source.into(),
            host: None,
            certificate_transcript: None,
            server_public_key: None,
        }
    }
}

impl<M, PHY> TlsVerifier<Aes128GcmSha256> for AteccVerifier<'_, M, PHY>
where
    M: RawMutex,
    PHY: embedded_hal::i2c::I2c,
{
    fn set_hostname_verification(&mut self, hostname: &str) -> Result<(), TlsError> {
        self.host.replace(
            heapless::String::try_from(hostname).map_err(|_| TlsError::InsufficientSpace)?,
        );
        Ok(())
    }

    fn verify_certificate(
        &mut self,
        transcript: &sha2::Sha256,
        cert: CertificateRef,
    ) -> Result<(), TlsError> {
        let atca = self.atca;
        let mut verify = |digest: &Digest, signature: &Signature, key: &PublicKey| {
            atca.verify_external_blocking(digest, signature, key)
                .map_err(|_| TlsError::InvalidCertificate)
        };

        let anchors = self
            .ca_pubkey_source
            .anchors()
            .iter()
            .filter_map(|anchor| match anchor {
                TrustAnchor::Key(key) => Some(*key),
                // An unreadable slot only rules out this anchor.
                TrustAnchor::Stored(slot) => atca.memory().pubkey_blocking(*slot).ok(),
            });
        let server_key =
            verify_chain_any(anchors, &cert.entries, self.host.as_deref(), &mut verify)?;

        self.server_public_key = Some(server_key);
        self.certificate_transcript = Some(transcript.clone().finalize().into());
        Ok(())
    }

    fn verify_signature(&mut self, verify: CertificateVerifyRef) -> Result<(), TlsError> {
        if verify.signature_scheme != SignatureScheme::EcdsaSecp256r1Sha256 {
            return Err(TlsError::InvalidSignatureScheme);
        }

        let server_pubkey = self
            .server_public_key
            .as_ref()
            .ok_or(TlsError::InvalidCertificate)?;

        // Build the verification message per RFC 8446 §4.4.3
        let handshake_hash = self
            .certificate_transcript
            .take()
            .ok_or(TlsError::InvalidHandshake)?;

        let ctx_str = b"TLS 1.3, server CertificateVerify\x00";
        let mut msg: Vec<u8, 146> = Vec::new();
        msg.resize(64, 0x20)
            .map_err(|_| TlsError::InsufficientSpace)?;
        msg.extend_from_slice(ctx_str)
            .map_err(|_| TlsError::InsufficientSpace)?;
        msg.extend_from_slice(&handshake_hash)
            .map_err(|_| TlsError::InsufficientSpace)?;

        // Hash the verification message with software SHA-256
        let hash = sha2::Sha256::digest(&msg);
        let digest = Digest::try_from(hash.as_slice()).map_err(|_| TlsError::CryptoError)?;

        // Convert DER signature
        let signature =
            Signature::from_der(verify.signature).map_err(|_| TlsError::InvalidSignature)?;

        // Verify using ATECC hardware
        self.atca
            .verify_external_blocking(&digest, &signature, server_pubkey)
            .map_err(|_| TlsError::InvalidSignature)?;

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Verifier — dispatches to AteccVerifier or NoVerify
// ---------------------------------------------------------------------------

#[allow(clippy::large_enum_variant)]
enum Verifier<'a, M: RawMutex, PHY> {
    Atecc(AteccVerifier<'a, M, PHY>),
    NoVerify(NoVerify),
}

impl<M, PHY> TlsVerifier<Aes128GcmSha256> for Verifier<'_, M, PHY>
where
    M: RawMutex,
    PHY: embedded_hal::i2c::I2c,
{
    fn set_hostname_verification(&mut self, hostname: &str) -> Result<(), TlsError> {
        match self {
            Self::Atecc(v) => v.set_hostname_verification(hostname),
            Self::NoVerify(v) => {
                <NoVerify as TlsVerifier<Aes128GcmSha256>>::set_hostname_verification(v, hostname)
            }
        }
    }

    fn verify_certificate(
        &mut self,
        transcript: &sha2::Sha256,
        cert: CertificateRef,
    ) -> Result<(), TlsError> {
        match self {
            Self::Atecc(v) => v.verify_certificate(transcript, cert),
            Self::NoVerify(v) => {
                <NoVerify as TlsVerifier<Aes128GcmSha256>>::verify_certificate(v, transcript, cert)
            }
        }
    }

    fn verify_signature(&mut self, verify: CertificateVerifyRef) -> Result<(), TlsError> {
        match self {
            Self::Atecc(v) => v.verify_signature(verify),
            Self::NoVerify(v) => {
                <NoVerify as TlsVerifier<Aes128GcmSha256>>::verify_signature(v, verify)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// AteccProvider
// ---------------------------------------------------------------------------

pub struct AteccProvider<'a, M: RawMutex, PHY, const CERT_SIZE: usize = 0> {
    atca: &'a AtCaClient<M, PHY>,
    sign_key: Slot,
    client_cert_source: Option<CertSource<'a>>,
    verifier: Verifier<'a, M, PHY>,
}

impl<'a, M: RawMutex, PHY> AteccProvider<'a, M, PHY, 0> {
    pub fn new(
        atca: &'a AtCaClient<M, PHY>,
        sign_key: Slot,
        ca_pubkey_source: impl Into<RootCaSource<'a>>,
    ) -> Self {
        Self {
            atca,
            sign_key,
            client_cert_source: None,
            verifier: Verifier::Atecc(AteccVerifier::new(atca, ca_pubkey_source)),
        }
    }

    /// Create a provider that skips server certificate verification.
    ///
    /// Useful for development, testing, or connecting to servers with
    /// self-signed certificates. **Not recommended for production use.**
    pub fn new_unverified(atca: &'a AtCaClient<M, PHY>, sign_key: Slot) -> Self {
        Self {
            atca,
            sign_key,
            client_cert_source: None,
            verifier: Verifier::NoVerify(NoVerify),
        }
    }

    /// Enable client certificate authentication for mutual TLS.
    ///
    /// `CERT_SIZE` controls the temporary stack buffer used when
    /// reconstructing a compressed certificate, or copying a DER certificate.
    pub fn with_client_cert<const N: usize>(
        self,
        cert: impl Into<CertSource<'a>>,
    ) -> AteccProvider<'a, M, PHY, N> {
        AteccProvider {
            atca: self.atca,
            sign_key: self.sign_key,
            client_cert_source: Some(cert.into()),
            verifier: self.verifier,
        }
    }
}

impl<'a, M, PHY, const CERT_SIZE: usize> embedded_tls::CryptoProvider
    for AteccProvider<'a, M, PHY, CERT_SIZE>
where
    M: RawMutex,
    PHY: embedded_hal::i2c::I2c,
{
    type CipherSuite = Aes128GcmSha256;
    type Signature = p256::ecdsa::DerSignature;

    fn rng(&mut self) -> impl signature::rand_core::CryptoRngCore {
        self.atca.random()
    }

    fn verifier(&mut self) -> Result<&mut impl TlsVerifier<Self::CipherSuite>, TlsError> {
        Ok(&mut self.verifier)
    }

    fn signer(
        &mut self,
    ) -> Result<(impl signature::SignerMut<Self::Signature>, SignatureScheme), TlsError> {
        Ok((
            self.atca.signer(self.sign_key),
            SignatureScheme::EcdsaSecp256r1Sha256,
        ))
    }

    fn client_cert(&mut self) -> Option<Certificate<impl AsRef<[u8]>>> {
        let source = self.client_cert_source.as_ref()?;
        match source {
            CertSource::Der(der) => Some(Certificate::X509(
                heapless::Vec::<u8, CERT_SIZE>::from_slice(der).ok()?,
            )),
            CertSource::Compressed(def) => {
                let mut buf = [0u8; CERT_SIZE];
                let len = self
                    .atca
                    .memory()
                    .read_certificate_blocking(def, &mut buf)
                    .ok()?;
                Some(Certificate::X509(
                    heapless::Vec::<u8, CERT_SIZE>::from_slice(&buf[..len]).ok()?,
                ))
            }
            CertSource::Lazy(loader) => {
                let mut buf = [0u8; CERT_SIZE];
                let len = loader(&mut buf)?;
                Some(Certificate::X509(
                    heapless::Vec::<u8, CERT_SIZE>::from_slice(&buf[..len]).ok()?,
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! Fixtures come from `tests/data/tls/gen.sh`.
    use super::*;
    use p256::ecdsa::{VerifyingKey, signature::hazmat::PrehashVerifier};

    macro_rules! fixture {
        ($path:literal) => {
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/data/tls/",
                $path
            ))
            .as_slice()
        };
    }

    const ROOT: &[u8] = fixture!("root.der");
    /// `ROOT`'s name and key, signed by an RSA root.
    const ROOT_CROSS_SIGNED: &[u8] = fixture!("root-cross-signed.der");
    const OTHER_ROOT: &[u8] = fixture!("other-root.der");
    /// Issued directly by `OTHER_ROOT`, without an intermediate.
    const OTHER_LEAF: &[u8] = fixture!("other-leaf.der");
    const INT: &[u8] = fixture!("int-pathlen0.der");
    const INT_NO_CERTSIGN: &[u8] = fixture!("int-no-certsign.der");
    const INT_NO_BASIC_CONSTRAINTS: &[u8] = fixture!("int-no-basic-constraints.der");
    const SUB_INT: &[u8] = fixture!("sub-int.der");
    const LEAF: &[u8] = fixture!("leaf.der");
    const WILDCARD_LEAF: &[u8] = fixture!("wildcard-leaf.der");
    const CN_ONLY_LEAF: &[u8] = fixture!("cn-only-leaf.der");
    const SAN_MISMATCH_LEAF: &[u8] = fixture!("san-mismatch-leaf.der");
    const END_ENTITY: &[u8] = fixture!("end-entity.der");
    const END_ENTITY_ISSUED_LEAF: &[u8] = fixture!("end-entity-issued-leaf.der");
    const OVER_PATHLEN_LEAF: &[u8] = fixture!("over-pathlen-leaf.der");
    const NO_CERTSIGN_LEAF: &[u8] = fixture!("no-certsign-leaf.der");
    const NO_BASIC_CONSTRAINTS_LEAF: &[u8] = fixture!("no-basic-constraints-leaf.der");
    const CA_LEAF: &[u8] = fixture!("ca-leaf.der");

    /// Stands in for the ATECC608 Verify(External) command.
    fn software_verify(
        digest: &Digest,
        signature: &Signature,
        key: &PublicKey,
    ) -> Result<(), TlsError> {
        let mut sec1 = [0u8; 65];
        sec1[0] = 0x04;
        sec1[1..].copy_from_slice(key.as_ref());
        VerifyingKey::from_sec1_bytes(&sec1)
            .map_err(|_| TlsError::DecodeError)?
            .verify_prehash(digest.as_ref(), signature)
            .map_err(|_| TlsError::InvalidCertificate)
    }

    fn key_of(der: &[u8]) -> PublicKey {
        match TrustAnchor::from_certificate_der(der).unwrap() {
            TrustAnchor::Key(key) => key,
            TrustAnchor::Stored(_) => unreachable!(),
        }
    }

    fn verify_any(anchors: &[&[u8]], host: &str, chain: &[&[u8]]) -> Result<PublicKey, TlsError> {
        let entries: Vec<CertificateEntryRef<'_>, 8> = chain
            .iter()
            .map(|der| CertificateEntryRef::X509(der))
            .collect();
        verify_chain_any(
            anchors.iter().map(|der| key_of(der)),
            &entries,
            Some(host),
            &mut software_verify,
        )
    }

    fn verify(anchor: &[u8], host: &str, chain: &[&[u8]]) -> Result<PublicKey, TlsError> {
        verify_any(&[anchor], host, chain)
    }

    fn rejected(result: Result<PublicKey, TlsError>) -> bool {
        matches!(result, Err(TlsError::InvalidCertificate))
    }

    #[test]
    fn chain_with_cross_signed_root_copy() {
        let key = verify(ROOT, "good.example", &[LEAF, INT, ROOT_CROSS_SIGNED]).unwrap();
        assert_eq!(key.as_ref(), key_of(LEAF).as_ref());
    }

    #[test]
    fn chain_without_root_copy() {
        verify(ROOT, "good.example", &[LEAF, INT]).unwrap();
    }

    #[test]
    fn leaf_issued_directly_by_the_root() {
        verify(OTHER_ROOT, "other.example", &[OTHER_LEAF, OTHER_ROOT]).unwrap();
        verify(OTHER_ROOT, "other.example", &[OTHER_LEAF]).unwrap();
    }

    #[test]
    fn rejects_other_hostname() {
        assert!(rejected(verify(ROOT, "other.example", &[LEAF, INT])));
        assert!(rejected(verify(OTHER_ROOT, "good.example", &[OTHER_LEAF])));
    }

    #[test]
    fn rejects_unrelated_anchor() {
        assert!(verify(OTHER_ROOT, "good.example", &[LEAF, INT]).is_err());
        assert!(verify(ROOT, "other.example", &[OTHER_LEAF]).is_err());
    }

    #[test]
    fn any_anchor_accepts_either_root() {
        for anchors in [[ROOT, OTHER_ROOT], [OTHER_ROOT, ROOT]] {
            verify_any(&anchors, "good.example", &[LEAF, INT]).unwrap();
            verify_any(&anchors, "good.example", &[LEAF, INT, ROOT_CROSS_SIGNED]).unwrap();
            verify_any(&anchors, "other.example", &[OTHER_LEAF]).unwrap();
        }
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let mut tampered: std::vec::Vec<u8> = LEAF.to_vec();
        *tampered.last_mut().unwrap() ^= 0x01;
        assert!(verify(ROOT, "good.example", &[&tampered, INT]).is_err());
    }

    #[test]
    fn end_entity_cannot_issue() {
        assert!(rejected(verify(
            ROOT,
            "good.example",
            &[END_ENTITY_ISSUED_LEAF, END_ENTITY, INT]
        )));
    }

    #[test]
    fn issuer_without_basic_constraints_cannot_issue() {
        assert!(rejected(verify(
            ROOT,
            "good.example",
            &[NO_BASIC_CONSTRAINTS_LEAF, INT_NO_BASIC_CONSTRAINTS]
        )));
    }

    #[test]
    fn path_length_constraint_enforced() {
        assert!(rejected(verify(
            ROOT,
            "good.example",
            &[OVER_PATHLEN_LEAF, SUB_INT, INT]
        )));
    }

    #[test]
    fn issuer_key_usage_must_allow_cert_sign() {
        assert!(rejected(verify(
            ROOT,
            "good.example",
            &[NO_CERTSIGN_LEAF, INT_NO_CERTSIGN]
        )));
    }

    #[test]
    fn ca_certificate_cannot_be_end_entity() {
        assert!(rejected(verify(ROOT, "good.example", &[CA_LEAF, INT])));
    }

    #[test]
    fn chain_of_only_the_anchor_is_rejected() {
        assert!(rejected(verify(ROOT, "root", &[ROOT])));
    }

    #[test]
    fn wildcard_san_matches_one_label() {
        verify(ROOT, "a.good.example", &[WILDCARD_LEAF, INT]).unwrap();
        assert!(rejected(verify(
            ROOT,
            "good.example",
            &[WILDCARD_LEAF, INT]
        )));
        assert!(rejected(verify(
            ROOT,
            "a.b.good.example",
            &[WILDCARD_LEAF, INT]
        )));
    }

    #[test]
    fn common_name_is_used_only_without_dns_san() {
        verify(ROOT, "good.example", &[CN_ONLY_LEAF, INT]).unwrap();
        assert!(rejected(verify(
            ROOT,
            "good.example",
            &[SAN_MISMATCH_LEAF, INT]
        )));
    }

    #[test]
    fn hostname_matching() {
        assert!(hostname_matches(b"good.example", "GOOD.example"));
        assert!(!hostname_matches(b"good.example", "a.good.example"));
        assert!(hostname_matches(b"*.good.example", "A.good.example"));
        assert!(!hostname_matches(b"*.example", "good.example"));
        assert!(!hostname_matches(b"*.good.example", ".good.example"));
    }
}
