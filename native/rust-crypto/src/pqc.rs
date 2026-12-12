use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature as EdSig, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand_core::RngCore;
use sha3::Sha3_256;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret as X25519Sec};

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuiteId {
    HybridStandardV1 = 1,
    HybridHighV1 = 2,
    PqRootSlhDsa128sV1 = 3,
    PqRootSlhDsa256sV1 = 4,
}

impl SuiteId {
    pub fn from_u8(v: u8) -> Result<Self, &'static str> {
        match v {
            1 => Ok(Self::HybridStandardV1),
            2 => Ok(Self::HybridHighV1),
            3 => Ok(Self::PqRootSlhDsa128sV1),
            4 => Ok(Self::PqRootSlhDsa256sV1),
            _ => Err("Unknown AlgorithmSuiteId"),
        }
    }
}

pub fn hkdf_sha3_256(ikm: &[u8], salt: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), &'static str> {
    let hk = Hkdf::<Sha3_256>::new(Some(salt), ikm);
    hk.expand(info, out).map_err(|_| "HKDF expansion failed")
}

pub fn hybrid_x25519_wrap_dek(
    recipient_classical_pub: &[u8; 32],
    recipient_key_ref: &[u8; 32],
    pqc_shared_secret: &[u8],
    dek: &[u8; 32],
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>), &'static str> {
    let mut eph_bytes = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut eph_bytes);
    let eph_sec = X25519Sec::from(eph_bytes);
    let eph_pub = X25519Pub::from(&eph_sec);
    let rec_pub = X25519Pub::from(*recipient_classical_pub);
    let classical_shared = eph_sec.diffie_hellman(&rec_pub);

    let mut ikm = Vec::with_capacity(32 + pqc_shared_secret.len());
    ikm.extend_from_slice(classical_shared.as_bytes());
    ikm.extend_from_slice(pqc_shared_secret);

    let mut kek = [0u8; 32];
    hkdf_sha3_256(&ikm, recipient_key_ref, b"sovereign.v1.hybrid_kem", &mut kek)?;

    let mut nonce_bytes = [0u8; 24];
    rand_core::OsRng.fill_bytes(&mut nonce_bytes);
    let cipher = XChaCha20Poly1305::new((&kek).into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload { msg: dek, aad: recipient_key_ref },
        )
        .map_err(|_| "AEAD wrap failed")?;

    Ok((eph_pub.as_bytes().to_vec(), nonce_bytes.to_vec(), ct))
}

pub fn hybrid_x25519_unwrap_dek(
    recipient_classical_sec: &[u8; 32],
    recipient_key_ref: &[u8; 32],
    eph_classical_pub: &[u8; 32],
    pqc_shared_secret: &[u8],
    nonce24: &[u8; 24],
    wrapped_dek: &[u8],
) -> Result<[u8; 32], &'static str> {
    let rec_sec = X25519Sec::from(*recipient_classical_sec);
    let eph_pub = X25519Pub::from(*eph_classical_pub);
    let classical_shared = rec_sec.diffie_hellman(&eph_pub);

    let mut ikm = Vec::with_capacity(32 + pqc_shared_secret.len());
    ikm.extend_from_slice(classical_shared.as_bytes());
    ikm.extend_from_slice(pqc_shared_secret);

    let mut kek = [0u8; 32];
    hkdf_sha3_256(&ikm, recipient_key_ref, b"sovereign.v1.hybrid_kem", &mut kek)?;

    let cipher = XChaCha20Poly1305::new((&kek).into());
    let pt = cipher
        .decrypt(
            XNonce::from_slice(nonce24),
            Payload { msg: wrapped_dek, aad: recipient_key_ref },
        )
        .map_err(|_| "AEAD unwrap failed")?;

    let dek: [u8; 32] = pt.try_into().map_err(|_| "Invalid DEK length")?;
    Ok(dek)
}

pub fn ed25519_sign_digest(secret32: &[u8; 32], digest32: &[u8; 32]) -> [u8; 64] {
    let sk = SigningKey::from_bytes(secret32);
    sk.sign(digest32).to_bytes()
}

pub fn ed25519_verify_digest(pub32: &[u8; 32], digest32: &[u8; 32], sig64: &[u8; 64]) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(pub32) else {
        return false;
    };
    let sig = EdSig::from_bytes(sig64);
    vk.verify(digest32, &sig).is_ok()
}
