// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! SSH keys and signature management.
//!
//! Client authentication proves possession of an SSH key for attribution. The key carries no
//! meaning beyond what the deployment assigns it.

// Handle raw SSH public keys, algorithms, and signatures.
#![allow(clippy::disallowed_types)]

use std::ops::Deref;

use bytes::{Buf as _, BufMut as _, BytesMut};
use ed25519_dalek::Signature as Ed25519Signature;
use p256::ecdsa;
use rand_core::OsRng;
use schemars::schema::Schema;
use schemars::{JsonSchema, SchemaGenerator};
use serde::{Deserialize, Serialize};
use signature::{Signer as _, Verifier};
use ssh_key::private::Ed25519Keypair;
use ssh_key::{Algorithm as SshAlgorithm, EcdsaCurve, HashAlg, Mpint};

use crate::authn::{AuthnError, AuthnParams};
use crate::keys::{Ecc256R, Ecc256S, KeyError, KeyId, Signed, SignedWithSsh, ToBeSigned};

/// A (de)serializable wrapper around [`ssh_key::PublicKey`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SshPublicKey(ssh_key::PublicKey);

/// The OpenSSH string in every format: [`ssh_key`]'s own serde drops
/// the comment in binary formats.
impl Serialize for SshPublicKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::Error as _;
        serializer.serialize_str(&self.0.to_openssh().map_err(S::Error::custom)?)
    }
}

impl<'de> Deserialize<'de> for SshPublicKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let openssh = <String as Deserialize>::deserialize(deserializer)?;
        ssh_key::PublicKey::from_openssh(&openssh)
            .map(Self)
            .map_err(D::Error::custom)
    }
}

impl SshPublicKey {
    pub fn to_openssh(&self) -> Result<String, KeyError> {
        Ok(self.0.to_openssh()?)
    }

    pub fn from_openssh(openssh: &str) -> Result<Self, KeyError> {
        Ok(Self(ssh_key::PublicKey::from_openssh(openssh)?))
    }

    pub fn key_id(&self) -> Result<KeyId, KeyError> {
        KeyId::try_from(&self.0)
    }

    pub fn is_acceptable_algorithm(&self) -> bool {
        use EcdsaCurve::*;
        use SshAlgorithm::*;
        matches!(
            self.algorithm(),
            Ecdsa { curve: NistP256 } | Ed25519 | SkEcdsaSha2NistP256 | SkEd25519
        )
    }

    pub fn is_sk_algorithm(&self) -> bool {
        use SshAlgorithm::*;
        matches!(self.algorithm(), SkEcdsaSha2NistP256 | SkEd25519)
    }

    /// The OpenSSH `SHA256:...` fingerprint.
    pub fn fingerprint(&self) -> String {
        self.0.fingerprint(HashAlg::Sha256).to_string()
    }

    pub fn verify(&self, message: &[u8], signature: &SshSignature) -> Result<(), KeyError> {
        signature.verify(message, self)
    }

    pub fn into_inner(self) -> ssh_key::PublicKey {
        self.0
    }
}

impl From<ssh_key::PublicKey> for SshPublicKey {
    fn from(key: ssh_key::PublicKey) -> Self {
        Self(key)
    }
}

impl Deref for SshPublicKey {
    type Target = ssh_key::PublicKey;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl JsonSchema for SshPublicKey {
    fn schema_name() -> String {
        <String as JsonSchema>::schema_name()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        <String as JsonSchema>::json_schema(generator)
    }

    fn is_referenceable() -> bool {
        <String as JsonSchema>::is_referenceable()
    }
}

/// Code phrase encoded signature.
#[derive(
    Clone, Debug, Deserialize, Eq, Hash, JsonSchema, Ord, PartialEq, PartialOrd, Serialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum EncodedSshSignature {
    P256 {
        r: Ecc256R,
        s: Ecc256S,
    },
    Ed25519 {
        r: Ecc256R,
        s: Ecc256S,
    },
    SkP256 {
        r: Ecc256R,
        s: Ecc256S,
        flags: u8,
        counter: u32,
    },
    SkEd25519 {
        r: Ecc256R,
        s: Ecc256S,
        flags: u8,
        counter: u32,
    },
}

impl EncodedSshSignature {
    pub(crate) fn decode(&self) -> Result<SshSignature, KeyError> {
        match self {
            EncodedSshSignature::P256 { r, s } => Ok(SshSignature::EcdsaSha256(
                ecdsa::Signature::from_scalars(r.to_be_bytes(), s.to_be_bytes())?,
            )),
            EncodedSshSignature::Ed25519 { r, s } => Ok(SshSignature::Ed25519(
                Ed25519Signature::from_components(r.to_be_bytes(), s.to_be_bytes()),
            )),
            EncodedSshSignature::SkP256 {
                r,
                s,
                flags,
                counter,
            } => {
                let mut bytes = BytesMut::new();
                put_mpint(&mut bytes, r.to_be_bytes())?;
                put_mpint(&mut bytes, s.to_be_bytes())?;
                bytes.put_u8(*flags);
                bytes.put_u32(*counter);
                Ok(SshSignature::SkEcdsaSha256(ssh_key::Signature::new(
                    SshAlgorithm::SkEcdsaSha2NistP256,
                    bytes.freeze(),
                )?))
            }
            EncodedSshSignature::SkEd25519 {
                r,
                s,
                flags,
                counter,
            } => {
                let mut bytes = BytesMut::new();
                bytes.extend(r.to_be_bytes());
                bytes.extend(s.to_be_bytes());
                bytes.put_u8(*flags);
                bytes.put_u32(*counter);
                Ok(SshSignature::SkEd25519(ssh_key::Signature::new(
                    SshAlgorithm::SkEd25519,
                    bytes.freeze(),
                )?))
            }
        }
    }

    pub(crate) fn from_auth_params(params: &mut AuthnParams) -> Result<Self, AuthnError> {
        match params.parse::<String>("alg")?.as_str() {
            "p256" => Ok(EncodedSshSignature::P256 {
                r: params.parse("r")?,
                s: params.parse("s")?,
            }),
            "ed25519" => Ok(EncodedSshSignature::Ed25519 {
                r: params.parse("r")?,
                s: params.parse("s")?,
            }),
            "sk-p256" => Ok(EncodedSshSignature::SkP256 {
                r: params.parse("r")?,
                s: params.parse("s")?,
                flags: params.parse("flags")?,
                counter: params.parse("counter")?,
            }),
            "sk-ed25519" => Ok(EncodedSshSignature::SkEd25519 {
                r: params.parse("r")?,
                s: params.parse("s")?,
                flags: params.parse("flags")?,
                counter: params.parse("counter")?,
            }),
            _ => Err(AuthnError::InvalidParam),
        }
    }

    pub(crate) fn format_auth_params(&self) -> String {
        match self {
            EncodedSshSignature::P256 { r, s } => format!("alg=p256, r={r}, s={s}"),
            EncodedSshSignature::Ed25519 { r, s } => format!("alg=ed25519, r={r}, s={s}"),
            EncodedSshSignature::SkP256 {
                r,
                s,
                flags,
                counter,
            } => format!("alg=sk-p256, r={r}, s={s}, flags={flags}, counter={counter}"),
            EncodedSshSignature::SkEd25519 {
                r,
                s,
                flags,
                counter,
            } => format!("alg=sk-ed25519, r={r}, s={s}, flags={flags}, counter={counter}"),
        }
    }
}

/// Decoded digital signature.
#[derive(Debug)]
pub enum SshSignature {
    EcdsaSha256(ecdsa::Signature),
    Ed25519(Ed25519Signature),
    SkEcdsaSha256(ssh_key::Signature),
    SkEd25519(ssh_key::Signature),
}

impl SshSignature {
    pub fn encode(&self) -> Result<EncodedSshSignature, KeyError> {
        match self {
            Self::EcdsaSha256(signature) => Ok(EncodedSshSignature::P256 {
                r: Ecc256R::from_be_bytes(signature.r().to_bytes().into()),
                s: Ecc256S::from_be_bytes(signature.s().to_bytes().into()),
            }),
            Self::Ed25519(signature) => Ok(EncodedSshSignature::Ed25519 {
                r: Ecc256R::from_be_bytes(*signature.r_bytes()),
                s: Ecc256S::from_be_bytes(*signature.s_bytes()),
            }),
            Self::SkEcdsaSha256(signature) => {
                let (signature, flags, counter) = sk_split(signature.as_bytes())?;
                let mut signature = BytesMut::from(signature);
                let r = get_mpint(&mut signature)?;
                let s = get_mpint(&mut signature)?;
                let e = || KeyError::InvalidSignatureEncoding;
                Ok(EncodedSshSignature::SkP256 {
                    r: Ecc256R::from_be_bytes(u256_be(r.as_positive_bytes().ok_or_else(e)?)?),
                    s: Ecc256S::from_be_bytes(u256_be(s.as_positive_bytes().ok_or_else(e)?)?),
                    flags,
                    counter,
                })
            }
            Self::SkEd25519(signature) => {
                let (signature, flags, counter) = sk_split(signature.as_bytes())?;
                let signature = Ed25519Signature::from_slice(signature)?;
                Ok(EncodedSshSignature::SkEd25519 {
                    r: Ecc256R::from_be_bytes(*signature.r_bytes()),
                    s: Ecc256S::from_be_bytes(*signature.s_bytes()),
                    flags,
                    counter,
                })
            }
        }
    }

    pub fn verify(&self, message: &[u8], public_key: &SshPublicKey) -> Result<(), KeyError> {
        match self {
            Self::EcdsaSha256(signature) => {
                Verifier::verify(&**public_key, message, &signature.try_into()?)?;
            }
            Self::Ed25519(signature) => {
                let signature =
                    ssh_key::Signature::new(SshAlgorithm::Ed25519, signature.to_bytes())?;
                Verifier::verify(&**public_key, message, &signature)?;
            }
            Self::SkEcdsaSha256(signature) | Self::SkEd25519(signature) => {
                let (_, flags, _) = sk_split(signature.as_bytes())?;
                if flags & SK_USER_PRESENCE == 0 {
                    return Err(KeyError::UserPresenceRequired);
                }
                Verifier::verify(&**public_key, message, signature)?;
            }
        }
        Ok(())
    }
}

/// Translate from an SSH signature.
impl TryFrom<ssh_key::Signature> for SshSignature {
    type Error = KeyError;

    fn try_from(signature: ssh_key::Signature) -> Result<Self, Self::Error> {
        use EcdsaCurve::*;
        use SshAlgorithm::*;
        match signature.algorithm() {
            Ecdsa { curve: NistP256 } => Ok(Self::EcdsaSha256(signature.try_into()?)),
            Ed25519 => Ok(Self::Ed25519(signature.try_into()?)),
            SkEcdsaSha2NistP256 => Ok(Self::SkEcdsaSha256(signature.to_owned())),
            SkEd25519 => Ok(Self::SkEd25519(signature.to_owned())),
            _ => Err(Self::Error::InvalidSignatureAlgorithm),
        }
    }
}

/// A signer using ephemeral keys, used in tests when we need to do signatures with an SSH key.
///
/// The underlying algorithm used is an implementation detail.
pub struct SshEphemeralSigner {
    pair: Ed25519Keypair,
}

impl SshEphemeralSigner {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            pair: Ed25519Keypair::random(&mut OsRng),
        }
    }

    pub fn sign<T: ToBeSigned>(&self, value: T) -> Result<Signed<T, SignedWithSsh>, KeyError> {
        let private: ed25519_dalek::SigningKey = self.pair.private.clone().into();
        let signature = SshSignature::Ed25519(private.sign(&value.to_be_signed()));
        Ok(Signed::new(value, self.key_id()?, signature.encode()?))
    }

    pub fn public_key(&self) -> SshPublicKey {
        ssh_key::PublicKey::from(self.pair.public).into()
    }

    pub fn key_id(&self) -> Result<KeyId, KeyError> {
        self.public_key().key_id()
    }
}

/// A `U256` from up to 32 big-endian bytes. An mpint's minimal
/// encoding may carry fewer, which `U256::from_be_slice` refuses.
fn u256_be(bytes: &[u8]) -> Result<[u8; 32], KeyError> {
    let Some(pad) = 32usize.checked_sub(bytes.len()) else {
        return Err(KeyError::InvalidSignatureEncoding);
    };
    let mut buf = [0; 32];
    buf[pad..].copy_from_slice(bytes);
    Ok(buf)
}

/// Append one SSH mpint, encoded from positive big-endian bytes.
fn put_mpint(buf: &mut BytesMut, bytes: impl AsRef<[u8]>) -> Result<(), KeyError> {
    let mpint = Mpint::from_positive_bytes(bytes.as_ref())?;
    let bytes = mpint.as_bytes();
    buf.put_u32(bytes.len() as u32);
    buf.put_slice(bytes);
    Ok(())
}

/// Take one SSH mpint off the front of `buf`.
fn get_mpint(buf: &mut BytesMut) -> Result<Mpint, KeyError> {
    let malformed = |_| KeyError::InvalidSignatureEncoding;
    let length = buf.try_get_u32().map_err(malformed)? as usize;
    if buf.remaining() < length {
        return Err(KeyError::InvalidSignatureEncoding);
    }
    let blob = buf.copy_to_bytes(length);
    Ok(Mpint::from_positive_bytes(&blob)?)
}

/// The `SK-*` signature flag bit attesting user presence (a touch).
const SK_USER_PRESENCE: u8 = 0x01;

/// Decode an `SK-*` signature into `(signature, flags, counter)`.
/// See <https://cvsweb.openbsd.org/src/usr.bin/ssh/PROTOCOL.u2f?annotate=HEAD>
fn sk_split(raw_signature: &[u8]) -> Result<(&[u8], u8, u32), KeyError> {
    const TRAILER_LEN: usize = 1 + 4;
    let n = raw_signature.len();
    if n < TRAILER_LEN {
        return Err(KeyError::SignatureTooShort);
    }
    let (signature, mut trailer) = raw_signature.split_at(n - TRAILER_LEN);
    let flags = trailer.get_u8();
    let counter = trailer.get_u32();
    assert!(trailer.is_empty(), "leftover trailer bytes");
    Ok((signature, flags, counter))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sk_split() {
        assert!(matches!(
            sk_split(b"").unwrap_err(),
            KeyError::SignatureTooShort
        ));
        assert!(matches!(
            sk_split(b"abcd").unwrap_err(),
            KeyError::SignatureTooShort
        ));
        assert!(matches!(
            sk_split(b"abcde").unwrap(),
            (&[], 0x61, 0x62_63_64_65)
        ));
        assert!(matches!(
            sk_split(b"sigabcde").unwrap(),
            (&[0x73, 0x69, 0x67], 0x61, 0x62_63_64_65)
        ));
    }
}
