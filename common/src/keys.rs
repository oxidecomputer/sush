// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Key, signature, and certificate management.
//!
//! Authority to run a job comes from its signature alone. The key carries no meaning beyond what
//! the deployment assigns it.

// Handle raw public keys, algorithms, and signatures.
#![allow(clippy::disallowed_types)]

use std::fmt::{self, Debug};
use std::marker::PhantomData;
use std::ops::Deref;

use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as _, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use p256::pkcs8::{self, EncodePrivateKey as _};
use p384::{
    SecretKey as P384SecretKey,
    ecdsa::{
        Signature as P384Signature, SigningKey as P384SigningKey, VerifyingKey as P384VerifyingKey,
    },
};
use rand::RngCore as _;
use rand_core::OsRng;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use signature::Verifier;
use ssh_key::Error as SshKeyError;
use thiserror::Error;
use x509_cert::der::asn1::{Any, BitString, OctetString};
use x509_cert::der::oid::ObjectIdentifier;
use x509_cert::der::oid::db::rfc5280::{
    ID_CE_BASIC_CONSTRAINTS, ID_CE_EXT_KEY_USAGE, ID_CE_KEY_USAGE,
};
use x509_cert::der::oid::db::rfc5912::{ECDSA_WITH_SHA_384, ID_EC_PUBLIC_KEY, SECP_384_R_1};
use x509_cert::der::oid::db::rfc8410::ID_ED_25519;
use x509_cert::der::pem::{LineEnding, PemLabel as _, encode_string as pem_encode};
use x509_cert::der::{Decode as _, Encode as _};
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages};
use x509_cert::ext::{AsExtension as _, Extension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfo};
use x509_cert::time::Validity;
use x509_cert::{Certificate, TbsCertificate, Version};

use crate::authn::{AuthnError, AuthnParams};
use crate::codephrases::InvalidCodephrase;
use crate::hash::{Hasher, hash};
use crate::ssh_keys::{EncodedSshSignature, SshPublicKey};

codephrase_newtype! {
    /// SHA-256 of a certificate subject or an identity public key,
    /// encoded as a pseudorandom code phrase for storage & transport.
    #[derive(
        Clone,
        Eq,
        Hash,
        JsonSchema,
        Ord,
        PartialEq,
        PartialOrd,
    )]
    pub struct KeyId = Codephrase88;
}

impl From<&Self> for KeyId {
    fn from(other: &Self) -> Self {
        other.to_owned()
    }
}

/// Key IDs are derived from a certificate's public key.
impl TryFrom<&Certificate> for KeyId {
    type Error = KeyError;

    fn try_from(cert: &Certificate) -> Result<Self, Self::Error> {
        let hash = hash(&cert.tbs_certificate.subject_public_key_info.to_der()?);
        Ok(KeyId::from_hash(hash))
    }
}

impl TryFrom<&ssh_key::PublicKey> for KeyId {
    type Error = KeyError;

    fn try_from(public_key: &ssh_key::PublicKey) -> Result<Self, Self::Error> {
        let hash = hash(&public_key.to_bytes()?);
        Ok(KeyId::from_hash(hash))
    }
}

codephrase_newtype! {
    /// The first half of a 256 bit elliptic-curve signature: the scalar
    /// `r` of an ECDSA pair, or the encoded point `R` of an Ed25519
    /// signature. It is carried as an opaque 256 bit value to which only
    /// the signature algorithm assigns meaning.
    #[derive(
        Clone,
        Eq,
        Hash,
        JsonSchema,
        Ord,
        PartialEq,
        PartialOrd,
    )]
    pub struct Ecc256R = Codephrase256;
}

codephrase_newtype! {
    /// The second half of a 256 bit elliptic-curve signature: the scalar
    /// `s` of an ECDSA pair, or the little-endian scalar `S` of an
    /// Ed25519 signature. It is carried as an opaque 256 bit value like
    /// [`Ecc256R`].
    #[derive(
        Clone,
        Eq,
        Hash,
        JsonSchema,
        Ord,
        PartialEq,
        PartialOrd,
    )]
    pub struct Ecc256S = Codephrase256;
}

codephrase_newtype! {
    /// The first half of a 384 bit elliptic-curve signature: the scalar `r` of
    /// an ECDSA pair. It is carried as an opaque 384 bit value to which only
    /// the signature algorithm assigns meaning.
    #[derive(
        Clone,
        Eq,
        Hash,
        JsonSchema,
        Ord,
        PartialEq,
        PartialOrd,
    )]
    pub struct Ecc384R = Codephrase384;
}

codephrase_newtype! {
    /// The second half of a 384 bit elliptic-curve signature: the scalar `s`
    /// of an ECDSA pair. It is carried as an opaque 384 bit value like
    /// [`Ecc384R`].
    #[derive(
        Clone,
        Eq,
        Hash,
        JsonSchema,
        Ord,
        PartialEq,
        PartialOrd,
    )]
    pub struct Ecc384S = Codephrase384;
}

/// Code phrase encoded signature.
#[derive(
    Clone, Debug, Deserialize, Eq, Hash, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum EncodedSignature {
    P384 { r: Ecc384R, s: Ecc384S },
    Ed25519 { r: Ecc256R, s: Ecc256S },
}

impl EncodedSignature {
    fn decode(&self) -> Result<Signature, KeyError> {
        match self {
            EncodedSignature::P384 { r, s } => Ok(Signature::EcdsaSha384(
                P384Signature::from_scalars(r.to_be_bytes(), s.to_be_bytes())?,
            )),
            EncodedSignature::Ed25519 { r, s } => Ok(Signature::Ed25519(
                Ed25519Signature::from_components(r.to_be_bytes(), s.to_be_bytes()),
            )),
        }
    }

    pub(crate) fn from_auth_params(params: &mut AuthnParams) -> Result<Self, AuthnError> {
        match params.parse::<String>("alg")?.as_str() {
            "p384" => Ok(EncodedSignature::P384 {
                r: params.parse("r")?,
                s: params.parse("s")?,
            }),
            "ed25519" => Ok(EncodedSignature::Ed25519 {
                r: params.parse("r")?,
                s: params.parse("s")?,
            }),
            _ => Err(AuthnError::InvalidParam),
        }
    }

    pub(crate) fn format_auth_params(&self) -> String {
        match self {
            EncodedSignature::P384 { r, s } => format!("alg=p384, r={r}, s={s}"),
            EncodedSignature::Ed25519 { r, s } => format!("alg=ed25519, r={r}, s={s}"),
        }
    }
}

/// Decoded digital signature.
#[derive(Debug)]
pub enum Signature {
    EcdsaSha384(P384Signature),
    Ed25519(Ed25519Signature),
}

impl Signature {
    pub fn to_bit_string(&self) -> Result<BitString, KeyError> {
        match self {
            Self::EcdsaSha384(signature) => Ok(BitString::from_bytes(
                signature.to_der().to_bytes().as_ref(),
            )?),
            Self::Ed25519(signature) => Ok(BitString::from_bytes(signature.to_bytes().as_slice())?),
        }
    }

    pub fn encode(&self) -> Result<EncodedSignature, KeyError> {
        match self {
            Self::EcdsaSha384(signature) => Ok(EncodedSignature::P384 {
                r: Ecc384R::from_be_bytes(signature.r().to_bytes().into()),
                s: Ecc384S::from_be_bytes(signature.s().to_bytes().into()),
            }),
            Self::Ed25519(signature) => Ok(EncodedSignature::Ed25519 {
                r: Ecc256R::from_be_bytes(*signature.r_bytes()),
                s: Ecc256S::from_be_bytes(*signature.s_bytes()),
            }),
        }
    }

    pub fn verify_with_spki(
        &self,
        message: &[u8],
        spki: &SubjectPublicKeyInfo<Any, BitString>,
    ) -> Result<(), KeyError> {
        let public_key_bytes = spki.subject_public_key.raw_bytes();
        match self {
            Self::EcdsaSha384(signature) => {
                let public_key = P384VerifyingKey::from_sec1_bytes(public_key_bytes)?;
                public_key.verify(message, signature)?;
            }
            Self::Ed25519(signature) => {
                let public_key = Ed25519VerifyingKey::from_bytes(
                    &public_key_bytes
                        .try_into()
                        .map_err(|_| KeyError::InvalidPublicKey)?,
                )?;
                public_key.verify(message, signature)?;
            }
        }
        Ok(())
    }
}

/// Extract the signature on a certificate.
impl TryFrom<&Certificate> for Signature {
    type Error = KeyError;

    fn try_from(cert: &Certificate) -> Result<Self, Self::Error> {
        if cert.signature_algorithm != cert.tbs_certificate.signature {
            return Err(Self::Error::InvalidSignatureAlgorithm);
        }

        let signature = cert.signature.raw_bytes();
        match cert.signature_algorithm {
            AlgorithmIdentifierOwned {
                oid: ECDSA_WITH_SHA_384,
                parameters: None,
            } => Ok(Self::EcdsaSha384(P384Signature::from_der(signature)?)),
            AlgorithmIdentifierOwned {
                oid: ID_ED_25519,
                parameters: None,
            } => Ok(Self::Ed25519(Ed25519Signature::from_slice(signature)?)),
            _ => Err(Self::Error::InvalidSignatureAlgorithm),
        }
    }
}

/// Produce a verifiable signature.
#[allow(async_fn_in_trait)]
pub trait Signer<P: SignKind = SignedWithX509> {
    type Error: std::fmt::Debug + std::fmt::Display;

    async fn sign<T: ToBeSigned>(&mut self, thing: T) -> Result<Signed<T, P>, Self::Error>;
}

/// Some data or a hash to be signed.
pub trait ToBeSigned {
    fn to_be_signed(&self) -> Vec<u8>;
}

impl<T: AsRef<[u8]>> ToBeSigned for T {
    /// Trivial transformation for raw bytes.
    fn to_be_signed(&self) -> Vec<u8> {
        self.as_ref().to_vec()
    }
}

/// Labeled, length-prefixed fields hashed into signable material.
/// Callers should omit fields at their default values, so signatures
/// made before a field existed still verify after it is added.
/// Labels and defaults must never be reused, renamed, or changed.
pub struct ToBeSignedFields(Hasher);

impl ToBeSignedFields {
    pub fn new(type_name: &[u8]) -> Self {
        let mut fields = Self(Hasher::new());
        fields.hash(type_name);
        fields
    }

    fn hash(&mut self, data: &[u8]) {
        self.0.update(&(data.len() as u64).to_be_bytes());
        self.0.update(data);
    }

    pub fn field(mut self, label: &[u8], value: &[u8]) -> Self {
        self.hash(label);
        self.hash(value);
        self
    }

    pub fn finish(self) -> Vec<u8> {
        self.0.finalize().as_bytes().to_vec()
    }
}

pub trait SignKind {
    type EncodedSignature: JsonSchema + Serialize + for<'de> Deserialize<'de> + Debug + Clone;
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
pub struct SignedWithX509;

impl SignKind for SignedWithX509 {
    type EncodedSignature = EncodedSignature;
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
pub struct SignedWithSsh;

impl SignKind for SignedWithSsh {
    type EncodedSignature = EncodedSshSignature;
}

/// A signed envelope around some data.
#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
pub struct Signed<T, P: SignKind = SignedWithX509> {
    payload: T,
    key_id: KeyId,
    signature: P::EncodedSignature,
    #[serde(skip)]
    _phantom: PhantomData<P>,
}

impl<T, P: SignKind> Signed<T, P> {
    pub fn new(payload: T, key_id: KeyId, signature: P::EncodedSignature) -> Self {
        Self {
            payload,
            key_id,
            signature,
            _phantom: PhantomData,
        }
    }

    pub fn into_payload(self) -> T {
        self.payload
    }

    pub fn payload(&self) -> &T {
        &self.payload
    }

    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    pub fn signature(&self) -> &P::EncodedSignature {
        &self.signature
    }
}

impl<T, P: SignKind> Deref for Signed<T, P> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.payload
    }
}

impl<T: ToBeSigned> Signed<T, SignedWithX509> {
    /// Verify that the signature on a payload was produced by the private key
    /// corresponding to the subject of `cert`.
    pub fn verify_with_cert(
        self,
        cert: &Certificate,
    ) -> Result<Verified<T, SignedWithX509>, KeyError> {
        let spki = &cert.tbs_certificate.subject_public_key_info;
        self.signature
            .decode()?
            .verify_with_spki(&self.to_be_signed(), spki)?;
        Ok(Verified {
            signed: self,
            verified_by: KeyId::try_from(cert)?,
        })
    }
}

impl<T: ToBeSigned> Signed<T, SignedWithSsh> {
    /// Verify that the signature on a payload was produced by the private key
    /// corresponding to the given SSH public key.
    pub fn verify_with_ssh_public_key(
        self,
        public_key: &SshPublicKey,
    ) -> Result<Verified<T, SignedWithSsh>, KeyError> {
        self.signature
            .decode()?
            .verify(&self.to_be_signed(), public_key)?;
        Ok(Verified {
            signed: self,
            verified_by: public_key.key_id()?,
        })
    }
}

/// An envelope whose signature has been verified. Deliberately not
/// deserializable, must be produced via verification.
#[derive(Clone, Debug, JsonSchema, Serialize)]
pub struct Verified<T, P: SignKind = SignedWithX509> {
    signed: Signed<T, P>,
    verified_by: KeyId,
}

impl<T, P: SignKind> Verified<T, P> {
    pub fn into_signed(self) -> Signed<T, P> {
        self.signed
    }

    pub fn payload(&self) -> &T {
        self.signed.payload()
    }

    pub fn into_payload(self) -> T {
        self.into_signed().into_payload()
    }

    pub fn verified_by(&self) -> &KeyId {
        &self.verified_by
    }
}

impl<T, P: SignKind> Deref for Verified<T, P> {
    type Target = Signed<T, P>;

    fn deref(&self) -> &Self::Target {
        &self.signed
    }
}

/// Supported signing key types.
#[derive(Clone, Copy, Debug)]
pub enum KeyType {
    /// EdDSA signatures over djb's Curve25519.
    Ed25519,

    /// ECDSA signatures over the NIST P-384 curve.
    P384,
}

/// A in-memory-only signing (a.k.a. private, secret) key.
enum SigningKey {
    Ed25519(Ed25519SigningKey),
    P384(P384SecretKey),
}

impl SigningKey {
    /// Generate a random signing key.
    fn new(key_type: KeyType) -> Self {
        match key_type {
            KeyType::Ed25519 => Self::Ed25519(Ed25519SigningKey::generate(&mut OsRng)),
            KeyType::P384 => Self::P384(P384SecretKey::random(&mut OsRng)),
        }
    }

    /// Sign a message with this key.
    fn sign(&self, message: &[u8]) -> Signature {
        match self {
            Self::Ed25519(key) => Signature::Ed25519(key.sign(message)),
            Self::P384(key) => Signature::EcdsaSha384(P384SigningKey::from(key).sign(message)),
        }
    }

    /// Identify the algorithm used for signatures with this key,
    /// i.e., what goes in the X.509 `signatureAlgorithm` and
    /// `TBSCertificate.signature` fields (which must match).
    fn signature_algorithm(&self) -> AlgorithmIdentifierOwned {
        match self {
            Self::Ed25519(_) => self.algorithm_id(),
            Self::P384(_) => AlgorithmIdentifierOwned {
                oid: ECDSA_WITH_SHA_384,
                parameters: None,
            },
        }
    }

    /// Identify the algorithm used for the key itself, i.e., what
    /// goes in the X.509 `SubjectPublicKeyInfo.algorithm` field.
    /// For ECDSA keys this includes the curve ID as a parameter.
    fn algorithm_id(&self) -> AlgorithmIdentifierOwned {
        match self {
            Self::Ed25519(_) => AlgorithmIdentifierOwned {
                oid: ID_ED_25519,
                parameters: None,
            },
            Self::P384(_) => AlgorithmIdentifierOwned {
                oid: ID_EC_PUBLIC_KEY,
                parameters: Some((&SECP_384_R_1).into()),
            },
        }
    }

    /// Retrieve the public key associated with this signing key.
    fn public_key(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(key) => key.verifying_key().as_bytes().to_vec(),
            Self::P384(key) => key.public_key().to_sec1_bytes().to_vec(),
        }
    }

    /// Build an X.509 `SubjectPublicKeyInfo` structure for this key.
    fn spki(&self) -> SubjectPublicKeyInfo<Any, BitString> {
        SubjectPublicKeyInfo {
            algorithm: self.algorithm_id(),
            subject_public_key: BitString::from_bytes(&self.public_key()).unwrap(),
        }
    }
}

/// What the certificate can be used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertificateUsage {
    /// Sign other certificates.
    CA,
    /// Sign job requests coming from the online signing service.
    SushJob,
    /// The certificate contains a Sush voucher.
    SushVoucher,
}

pub fn certificate_usages_from_cert(cert: &Certificate) -> Result<Vec<CertificateUsage>, KeyError> {
    let mut usages = Vec::new();

    // Some checks have to be deferred to after the loop.
    let mut has_ca = false;
    let mut has_key_cert_sign = false;
    let mut has_explicit_usages = false;
    let mut has_voucher_ext = false;

    for extension in cert.tbs_certificate.extensions.iter().flatten() {
        match (extension.extn_id, extension.critical) {
            (ID_CE_BASIC_CONSTRAINTS, true) => {
                let parsed = BasicConstraints::from_der(extension.extn_value.as_bytes())?;
                if parsed.ca {
                    has_ca = true;
                }
            }
            (ID_CE_KEY_USAGE, true) => {
                let parsed = KeyUsage::from_der(extension.extn_value.as_bytes())?;
                if parsed.key_cert_sign() {
                    has_key_cert_sign = true;
                }
                has_explicit_usages = true;
            }
            (ID_CE_EXT_KEY_USAGE, true) => {
                let parsed = ExtendedKeyUsage::from_der(extension.extn_value.as_bytes())?;
                if parsed.0.contains(&SUSH_JOB_EXT_KEY_USAGE) {
                    usages.push(CertificateUsage::SushJob);
                }
                has_explicit_usages = true;
            }
            (VOUCHER_OID, true) => has_voucher_ext = true,
            (oid, true) => {
                return Err(KeyError::UnknownCriticalExtension(
                    cert.tbs_certificate.subject.to_string(),
                    oid,
                ));
            }
            _ => {}
        }
    }

    if has_ca && has_key_cert_sign {
        usages.push(CertificateUsage::CA);
    }
    if !has_explicit_usages && has_voucher_ext {
        usages.push(CertificateUsage::SushVoucher);
    }
    Ok(usages)
}

const SUSH_JOB_EXT_KEY_USAGE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57551.2.2");

/// A signature in a trenchcoat; see RFD 620 §4.6.2.1. Allocated in OANA.
pub const VOUCHER_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57551.3.1");

/// Domain separation for [`voucher_digest`]. ASCII, so the preimage
/// can never collide with a DER certificate, which begins `0x30`.
const VOUCHER_TAG: &[u8] = b"sush-proxy-voucher-v0:";

/// Produce the SHA-3 digest the RoT signs to make a voucher for a key.
/// We must use only its public key info, because it is to be embedded
/// in a self-signed certificate.
pub fn voucher_digest(spki: &SubjectPublicKeyInfo<Any, BitString>) -> Result<[u8; 32], KeyError> {
    let mut hasher = Hasher::new();
    hasher.update(VOUCHER_TAG);
    hasher.update(&spki.to_der()?);
    Ok(*hasher.finalize().as_bytes())
}

pub struct EphemeralKey {
    key: SigningKey,
    key_id: KeyId,
    cert: Certificate,
}

impl EphemeralKey {
    /// **For tests only:** Ephemeral root key with self-signed cert.
    pub fn new_root(
        key_type: KeyType,
        subject: Name,
        validity: Validity,
        usage: CertificateUsage,
    ) -> Result<Self, KeyError> {
        let key = SigningKey::new(key_type);
        let cert = Self::self_signed_cert(&key, subject, validity, usage)?;
        let key_id = KeyId::try_from(&cert)?;
        Signature::try_from(&cert)?.verify_with_spki(
            &cert.tbs_certificate.to_der()?,
            &cert.tbs_certificate.subject_public_key_info,
        )?;
        Ok(Self { key, key_id, cert })
    }

    /// Ephemeral key with cert signed by an external authority,
    /// e.g., a platform RoT. `sign` takes the TBS certificate DER
    /// and returns raw signature bytes in whatever convention the
    /// authority and its verifiers share. `signature_algorithm` is
    /// the authority's claimed scheme. A nonstandard convention has
    /// no identifier of its own, so the cert may not verify under
    /// the algorithm it declares.
    pub fn new_delegated<E: fmt::Display>(
        key_type: KeyType,
        subject: Name,
        issuer: Name,
        validity: Validity,
        usage: CertificateUsage,
        signature_algorithm: AlgorithmIdentifierOwned,
        sign: impl FnOnce(&[u8]) -> Result<Vec<u8>, E>,
    ) -> Result<Self, KeyError> {
        let key = SigningKey::new(key_type);
        let tbs_certificate = Self::tbs_certificate(
            &key,
            Self::generate_serial_number()?,
            signature_algorithm,
            subject,
            issuer,
            validity,
            usage,
        )?;
        let tbs = tbs_certificate.to_der()?;
        let signature = sign(&tbs).map_err(KeyError::signer)?;
        let cert = Certificate {
            signature_algorithm: tbs_certificate.signature.to_owned(),
            signature: BitString::from_bytes(&signature)?,
            tbs_certificate,
        };
        let key_id = KeyId::try_from(&cert)?;
        Ok(Self { key, key_id, cert })
    }

    /// Ephemeral key with a self-signed cert carrying a voucher
    /// embedded as a critical extension under [`VOUCHER_OID`].
    pub fn new_vouched<E: fmt::Display>(
        key_type: KeyType,
        subject: Name,
        validity: Validity,
        vouch: impl FnOnce(&[u8; 32]) -> Result<Vec<u8>, E>,
    ) -> Result<Self, KeyError> {
        let key = SigningKey::new(key_type);
        let voucher = vouch(&voucher_digest(&key.spki())?).map_err(KeyError::signer)?;
        let signature_algorithm = key.signature_algorithm();
        let mut tbs_certificate = Self::tbs_certificate(
            &key,
            Self::generate_serial_number()?,
            signature_algorithm.clone(),
            subject.clone(),
            subject,
            validity,
            CertificateUsage::SushVoucher,
        )?;

        let extension = Extension {
            extn_id: VOUCHER_OID,
            critical: true,
            extn_value: OctetString::new(voucher)?,
        };
        if let Some(extensions) = &mut tbs_certificate.extensions {
            extensions.push(extension);
        } else {
            tbs_certificate.extensions = Some(vec![extension]);
        }

        let signature = key.sign(&tbs_certificate.to_der()?).to_bit_string()?;
        let cert = Certificate {
            signature_algorithm,
            signature,
            tbs_certificate,
        };
        let key_id = KeyId::try_from(&cert)?;
        Ok(Self { key, key_id, cert })
    }

    /// Ephemeral key with cert signed by a parent.
    pub async fn new_child(
        key_type: KeyType,
        subject: Name,
        issuer: Name,
        validity: Validity,
        usage: CertificateUsage,
        signer: &mut impl Signer,
        signature_algorithm: AlgorithmIdentifierOwned,
    ) -> Result<Self, KeyError> {
        let key = SigningKey::new(key_type);
        let tbs_certificate = Self::tbs_certificate(
            &key,
            Self::generate_serial_number()?,
            signature_algorithm,
            subject.to_owned(),
            issuer.to_owned(),
            validity,
            usage,
        )?;
        let cert = Self::sign_cert(tbs_certificate, signer)
            .await
            .map_err(|e| KeyError::Signer(e.to_string()))?;
        let key_id = KeyId::try_from(&cert)?;
        Ok(Self { key, key_id, cert })
    }

    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    pub fn signature_algorithm(&self) -> AlgorithmIdentifierOwned {
        self.key.signature_algorithm()
    }

    pub fn cert(&self) -> &Certificate {
        &self.cert
    }

    /// Export the private key as PKCS#8 PEM, e.g., for TLS.
    pub fn private_key_pem(&self) -> Result<String, KeyError> {
        let pem = match &self.key {
            SigningKey::Ed25519(key) => key.to_pkcs8_pem(LineEnding::LF)?,
            SigningKey::P384(key) => key.to_pkcs8_pem(LineEnding::LF)?,
        };
        Ok(pem.to_string())
    }

    pub fn subject(&self) -> Name {
        self.cert.tbs_certificate.subject.clone()
    }

    fn generate_serial_number() -> Result<SerialNumber, KeyError> {
        let mut random = [0; 16];
        OsRng.fill_bytes(&mut random);

        Ok(SerialNumber::new(&random)?)
    }

    fn tbs_certificate(
        key: &SigningKey,
        serial_number: SerialNumber,
        signature: AlgorithmIdentifierOwned,
        subject: Name,
        issuer: Name,
        validity: Validity,
        usage: CertificateUsage,
    ) -> Result<TbsCertificate, KeyError> {
        let mut extensions = Vec::new();
        match usage {
            CertificateUsage::CA => {
                extensions.push(
                    BasicConstraints {
                        ca: true,
                        path_len_constraint: None,
                    }
                    .to_extension(&subject, &extensions)?,
                );
                extensions.push(
                    KeyUsage(KeyUsages::KeyCertSign.into()).to_extension(&subject, &extensions)?,
                );
            }
            CertificateUsage::SushJob => {
                extensions.push(
                    ExtendedKeyUsage(vec![SUSH_JOB_EXT_KEY_USAGE])
                        .to_extension(&subject, &extensions)?,
                );
            }
            CertificateUsage::SushVoucher => {}
        }

        Ok(TbsCertificate {
            version: Version::V3,
            serial_number,
            signature,
            issuer,
            validity,
            subject,
            subject_public_key_info: key.spki(),
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: if !extensions.is_empty() {
                Some(extensions)
            } else {
                None
            },
        })
    }

    fn self_signed_cert(
        key: &SigningKey,
        subject: Name,
        validity: Validity,
        usage: CertificateUsage,
    ) -> Result<Certificate, KeyError> {
        let signature_algorithm = key.signature_algorithm();
        let tbs_certificate = Self::tbs_certificate(
            key,
            Self::generate_serial_number()?,
            signature_algorithm.clone(),
            subject.clone(),
            subject,
            validity,
            usage,
        )?;
        let signature = key.sign(&tbs_certificate.to_der()?).to_bit_string()?;
        Ok(Certificate {
            tbs_certificate,
            signature_algorithm,
            signature,
        })
    }

    async fn sign_cert(
        tbs_certificate: TbsCertificate,
        signer: &mut impl Signer,
    ) -> Result<Certificate, KeyError> {
        let tbs = tbs_certificate.to_der()?;
        let signature_algorithm = tbs_certificate.signature.to_owned();
        let signature = signer
            .sign(&tbs)
            .await
            .map_err(KeyError::signer)?
            .signature
            .decode()?
            .to_bit_string()?;
        Ok(Certificate {
            tbs_certificate,
            signature_algorithm,
            signature,
        })
    }
}

impl Signer for EphemeralKey {
    type Error = KeyError;

    async fn sign<T: ToBeSigned>(&mut self, what: T) -> Result<Signed<T>, Self::Error> {
        let signature = self.key.sign(&what.to_be_signed());
        Ok(Signed::new(what, self.key_id.clone(), signature.encode()?))
    }
}

/// Encode a vector of certs as PEM and join them on newline for transport.
pub fn pem_cert_chain(certs: Vec<Certificate>) -> Result<String, KeyError> {
    Ok(certs
        .into_iter()
        .map(|cert| cert.to_der())
        .collect::<Result<Vec<Vec<u8>>, _>>()?
        .into_iter()
        .map(|cert| pem_encode(Certificate::PEM_LABEL, LineEnding::LF, &cert))
        .collect::<Result<Vec<String>, _>>()?
        .join("\n"))
}

/// What went wrong handling a key, signature, or certificate.
#[derive(Debug, Error)]
pub enum KeyError {
    #[error("DER encoding error: {0}")]
    Der(#[from] x509_cert::der::Error),
    #[error(transparent)]
    InvalidCodephrase(#[from] InvalidCodephrase),
    #[error("Invalid key ID")]
    InvalidKeyId,
    #[error("Invalid subject public key")]
    InvalidPublicKey,
    #[error("Invalid public key algorithm")]
    InvalidPublicKeyAlgorithm,
    #[error("Invalid signature algorithm")]
    InvalidSignatureAlgorithm,
    #[error("Invalid signature encoding")]
    InvalidSignatureEncoding,
    #[error("Can't find certificate for key `{0}`")]
    MissingCert(KeyId),
    #[error(transparent)]
    Pem(#[from] pem_rfc7468::Error),
    #[error("PKCS#8 encoding error: {0}")]
    Pkcs8(#[from] pkcs8::Error),
    #[error("Signature error: {0}")]
    Signature(#[from] signature::Error),
    #[error("Invalid signature: too short")]
    SignatureTooShort,
    #[error("Signing error: {0}")]
    Signer(String),
    #[error("SSH key error: {0}")]
    SshKey(#[from] SshKeyError),
    #[error("Trust anchor `{0}` is not signed by a preceding anchor")]
    UnanchoredCert(KeyId),
    #[error("Signature does not attest user presence")]
    UserPresenceRequired,
    #[error("Certificate {0} doesn't have key usage {1:?}")]
    WrongCertificateUsage(String, CertificateUsage),
    #[error("Certificate {0} has unknown critical extension with OID {1}")]
    UnknownCriticalExtension(String, ObjectIdentifier),
}

impl KeyError {
    fn signer(error: impl std::fmt::Display) -> Self {
        Self::Signer(error.to_string())
    }
}

#[cfg(test)]
mod test {
    use std::collections::HashSet;
    use std::time::Duration;

    use crate::authn::Nonce;

    use super::*;

    /// The voucher digest is a convention shared with the
    /// signatures on deployed proxy certificates. If this
    /// fails, STOP: existing vouchers would no longer verify.
    #[test]
    fn pin_voucher_digest() {
        let spki = SubjectPublicKeyInfo {
            algorithm: AlgorithmIdentifierOwned {
                oid: ID_ED_25519,
                parameters: None,
            },
            subject_public_key: BitString::from_bytes(&[0x42; 32]).unwrap(),
        };
        assert_eq!(
            voucher_digest(&spki).unwrap(),
            [
                0x3c, 0x39, 0xf5, 0x94, 0x94, 0xa7, 0x6c, 0xe4, 0x37, 0x01, 0x97, 0xa3, 0xfc, 0xbd,
                0xf1, 0x28, 0x52, 0x3f, 0x87, 0x0b, 0x07, 0xf2, 0x44, 0x99, 0xcf, 0xf0, 0xdb, 0x14,
                0x97, 0x03, 0xa6, 0xeb,
            ],
        );
    }

    /// A vouched certificate is self-signed, has the voucher as its
    /// one critical extension, and verifies against the vouching key.
    #[test]
    fn vouched_cert_round_trip() {
        let authority = ed25519_dalek::SigningKey::generate(&mut OsRng);
        let key = EphemeralKey::new_vouched(
            KeyType::Ed25519,
            "CN=vouched".parse().unwrap(),
            Validity::from_now(Duration::from_secs(60)).unwrap(),
            |digest| Ok::<_, KeyError>(authority.sign(digest).to_vec()),
        )
        .unwrap();
        let extensions = key.cert().tbs_certificate.extensions.as_ref().unwrap();
        let [extension] = extensions.as_slice() else {
            panic!("expected exactly one extension");
        };
        assert_eq!(extension.extn_id, VOUCHER_OID);
        assert!(extension.critical);

        let digest = voucher_digest(&key.cert().tbs_certificate.subject_public_key_info).unwrap();
        let signature =
            ed25519_dalek::Signature::from_slice(extension.extn_value.as_bytes()).unwrap();
        authority
            .verifying_key()
            .verify_strict(&digest, &signature)
            .unwrap();
    }

    #[tokio::test]
    async fn signing() {
        let mut key = EphemeralKey::new_root(
            KeyType::P384,
            String::from("CN=Ephemeral Test Signing Key,O=Oxide Computer Company,C=US")
                .parse()
                .unwrap(),
            Validity::from_now(Duration::from_secs(60)).unwrap(),
            CertificateUsage::SushJob,
        )
        .unwrap();
        let mut signatures = HashSet::new();
        for _ in 0..100 {
            let nonce = Nonce::random();
            let signed = key.sign(nonce.to_be_bytes()).await.unwrap();
            assert_eq!(signed.key_id(), key.key_id());
            assert_eq!(*signed.payload(), nonce.to_be_bytes());
            let signature = signed.signature();
            assert!(signatures.insert(signature.clone()), "duplicate signature");
            let signature_string = serde_json::to_string(&signature).unwrap();
            assert!(signature_string.starts_with("{\"p384\":{\"r\":\""));
            assert!(signature_string.contains("\"s\":\""));
            assert!(signature_string.ends_with("\"}}"));
            assert_eq!(
                serde_json::from_str::<EncodedSignature>(&signature_string).unwrap(),
                *signature
            );
            let verified = signed.verify_with_cert(key.cert()).unwrap();
            assert_eq!(verified.verified_by(), key.key_id());
            assert_eq!(verified.into_payload(), nonce.to_be_bytes());
        }
    }
}
