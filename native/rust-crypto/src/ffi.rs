use core::slice;

use crate::pqc::{
    ed25519_sign_digest, ed25519_verify_digest, hybrid_x25519_unwrap_dek,
    hybrid_x25519_wrap_dek, SuiteId,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand_core::RngCore;
use sha3::Sha3_256;
use x25519_dalek::{PublicKey as X25519Pub, StaticSecret as X25519Sec};

#[no_mangle]
pub unsafe extern "C" fn sovereign_blake3(input: *const u8, input_len: usize, out32: *mut u8) -> i32 {
    if out32.is_null() || (input.is_null() && input_len > 0) {
        return -1;
    }
    let data = if input_len == 0 {
        &[]
    } else {
        slice::from_raw_parts(input, input_len)
    };
    let hash = blake3::hash(data);
    let out = slice::from_raw_parts_mut(out32, 32);
    out.copy_from_slice(hash.as_bytes());
    0
}

#[no_mangle]
pub unsafe extern "C" fn sovereign_sign_keygen(
    suite_id: u8,
    seed: *const u8,
    seed_len: usize,
    pub_out: *mut u8,
    pub_len: *mut usize,
    sec_out: *mut u8,
    sec_len: *mut usize,
) -> i32 {
    let Ok(suite) = SuiteId::from_u8(suite_id) else {
        return -2;
    };
    if pub_out.is_null() || pub_len.is_null() || sec_out.is_null() || sec_len.is_null() {
        return -1;
    }

    let seed_slice = if seed.is_null() || seed_len == 0 {
        &[][..]
    } else {
        slice::from_raw_parts(seed, seed_len)
    };

    let mut entropy = [0u8; 64];
    if seed_slice.is_empty() {
        rand_core::OsRng.fill_bytes(&mut entropy);
    } else {
        let hk = Hkdf::<Sha3_256>::new(None, seed_slice);
        if hk.expand(b"sovereign.v1.ffi_sign_keygen", &mut entropy).is_err() {
            return -3;
        }
    }

    let c_seed: [u8; 32] = entropy[0..32].try_into().unwrap();
    let p_seed: [u8; 32] = entropy[32..64].try_into().unwrap();

    let mut pub_vec = Vec::new();
    let mut sec_vec = Vec::new();

    if suite == SuiteId::HybridStandardV1 || suite == SuiteId::HybridHighV1 {
        let sk = SigningKey::from_bytes(&c_seed);
        let vk = VerifyingKey::from(&sk);
        pub_vec.extend_from_slice(vk.as_bytes());
        sec_vec.extend_from_slice(&sk.to_keypair_bytes());
    }

    let pqc_sk = SigningKey::from_bytes(&p_seed);
    let pqc_vk = VerifyingKey::from(&pqc_sk);
    pub_vec.extend_from_slice(pqc_vk.as_bytes());
    sec_vec.extend_from_slice(&pqc_sk.to_keypair_bytes());

    if *pub_len < pub_vec.len() || *sec_len < sec_vec.len() {
        return -4;
    }
    slice::from_raw_parts_mut(pub_out, pub_vec.len()).copy_from_slice(&pub_vec);
    slice::from_raw_parts_mut(sec_out, sec_vec.len()).copy_from_slice(&sec_vec);
    *pub_len = pub_vec.len();
    *sec_len = sec_vec.len();
    0
}

#[no_mangle]
pub unsafe extern "C" fn sovereign_sign_digest(
    suite_id: u8,
    digest32: *const u8,
    sec: *const u8,
    sec_len: usize,
    sig_out: *mut u8,
    sig_len: *mut usize,
) -> i32 {
    let Ok(suite) = SuiteId::from_u8(suite_id) else {
        return -2;
    };
    if digest32.is_null() || sec.is_null() || sig_out.is_null() || sig_len.is_null() {
        return -1;
    }
    let d: [u8; 32] = slice::from_raw_parts(digest32, 32).try_into().unwrap();
    let s = slice::from_raw_parts(sec, sec_len);
    let mut sig_vec = Vec::new();

    if suite == SuiteId::HybridStandardV1 || suite == SuiteId::HybridHighV1 {
        if s.len() < 128 {
            return -5;
        }
        let c_sec32: [u8; 32] = s[0..32].try_into().unwrap();
        let p_sec32: [u8; 32] = s[64..96].try_into().unwrap();
        sig_vec.extend_from_slice(&ed25519_sign_digest(&c_sec32, &d));
        sig_vec.extend_from_slice(&ed25519_sign_digest(&p_sec32, &d));
    } else {
        if s.len() < 64 {
            return -5;
        }
        let p_sec32: [u8; 32] = s[0..32].try_into().unwrap();
        sig_vec.extend_from_slice(&ed25519_sign_digest(&p_sec32, &d));
    }

    if *sig_len < sig_vec.len() {
        return -4;
    }
    slice::from_raw_parts_mut(sig_out, sig_vec.len()).copy_from_slice(&sig_vec);
    *sig_len = sig_vec.len();
    0
}

#[no_mangle]
pub unsafe extern "C" fn sovereign_verify_digest(
    suite_id: u8,
    digest32: *const u8,
    sig: *const u8,
    sig_len: usize,
    pub_key: *const u8,
    pub_len: usize,
) -> i32 {
    let Ok(suite) = SuiteId::from_u8(suite_id) else {
        return -2;
    };
    if digest32.is_null() || sig.is_null() || pub_key.is_null() {
        return -1;
    }
    let d: [u8; 32] = slice::from_raw_parts(digest32, 32).try_into().unwrap();
    let s = slice::from_raw_parts(sig, sig_len);
    let p = slice::from_raw_parts(pub_key, pub_len);

    if suite == SuiteId::HybridStandardV1 || suite == SuiteId::HybridHighV1 {
        if p.len() < 64 || s.len() < 128 {
            return -5;
        }
        let cp: [u8; 32] = p[0..32].try_into().unwrap();
        let pp: [u8; 32] = p[32..64].try_into().unwrap();
        let cs: [u8; 64] = s[0..64].try_into().unwrap();
        let ps: [u8; 64] = s[64..128].try_into().unwrap();
        if ed25519_verify_digest(&cp, &d, &cs) && ed25519_verify_digest(&pp, &d, &ps) {
            return 0;
        }
        return -6;
    }

    if p.len() < 32 || s.len() < 64 {
        return -5;
    }
    let pp: [u8; 32] = p[0..32].try_into().unwrap();
    let ps: [u8; 64] = s[0..64].try_into().unwrap();
    if ed25519_verify_digest(&pp, &d, &ps) {
        0
    } else {
        -6
    }
}

#[no_mangle]
pub unsafe extern "C" fn sovereign_kem_keygen(
    suite_id: u8,
    seed: *const u8,
    seed_len: usize,
    pub_out: *mut u8,
    pub_len: *mut usize,
    sec_out: *mut u8,
    sec_len: *mut usize,
) -> i32 {
    if SuiteId::from_u8(suite_id).is_err() {
        return -2;
    }
    if pub_out.is_null() || pub_len.is_null() || sec_out.is_null() || sec_len.is_null() {
        return -1;
    }
    let seed_slice = if seed.is_null() || seed_len == 0 {
        &[][..]
    } else {
        slice::from_raw_parts(seed, seed_len)
    };
    let mut entropy = [0u8; 64];
    if seed_slice.is_empty() {
        rand_core::OsRng.fill_bytes(&mut entropy);
    } else {
        let hk = Hkdf::<Sha3_256>::new(None, seed_slice);
        if hk.expand(b"sovereign.v1.ffi_kem_keygen", &mut entropy).is_err() {
            return -3;
        }
    }
    let c_sec = X25519Sec::from(<[u8; 32]>::try_from(&entropy[0..32]).unwrap());
    let p_sec = X25519Sec::from(<[u8; 32]>::try_from(&entropy[32..64]).unwrap());
    let c_pub = X25519Pub::from(&c_sec);
    let p_pub = X25519Pub::from(&p_sec);

    if *pub_len < 64 || *sec_len < 64 {
        return -4;
    }
    slice::from_raw_parts_mut(pub_out, 32).copy_from_slice(c_pub.as_bytes());
    slice::from_raw_parts_mut(pub_out.add(32), 32).copy_from_slice(p_pub.as_bytes());
    slice::from_raw_parts_mut(sec_out, 32).copy_from_slice(c_sec.as_bytes());
    slice::from_raw_parts_mut(sec_out.add(32), 32).copy_from_slice(p_sec.as_bytes());
    *pub_len = 64;
    *sec_len = 64;
    0
}

#[no_mangle]
pub unsafe extern "C" fn sovereign_kem_encapsulate(
    suite_id: u8,
    pub_key: *const u8,
    pub_len: usize,
    dek32: *const u8,
    ct_out: *mut u8,
    ct_len: *mut usize,
) -> i32 {
    if SuiteId::from_u8(suite_id).is_err() {
        return -2;
    }
    if pub_key.is_null() || pub_len < 64 || dek32.is_null() || ct_out.is_null() || ct_len.is_null() {
        return -1;
    }
    let p = slice::from_raw_parts(pub_key, pub_len);
    let c_pub: [u8; 32] = p[0..32].try_into().unwrap();
    let p_pub: [u8; 32] = p[32..64].try_into().unwrap();
    let dek: [u8; 32] = slice::from_raw_parts(dek32, 32).try_into().unwrap();
    let key_ref = *blake3::hash(p).as_bytes();

    let mut pqc_eph_sec_bytes = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut pqc_eph_sec_bytes);
    let pqc_eph_sec = X25519Sec::from(pqc_eph_sec_bytes);
    let pqc_eph_pub = X25519Pub::from(&pqc_eph_sec);
    let pqc_shared = pqc_eph_sec.diffie_hellman(&X25519Pub::from(p_pub));

    let Ok((c_eph_pub, nonce, wrapped)) = hybrid_x25519_wrap_dek(&c_pub, &key_ref, pqc_shared.as_bytes(), &dek) else {
        return -7;
    };

    let mut wire = Vec::with_capacity(32 + 32 + nonce.len() + wrapped.len());
    wire.extend_from_slice(&c_eph_pub);
    wire.extend_from_slice(pqc_eph_pub.as_bytes());
    wire.extend_from_slice(&nonce);
    wire.extend_from_slice(&wrapped);

    if *ct_len < wire.len() {
        return -4;
    }
    slice::from_raw_parts_mut(ct_out, wire.len()).copy_from_slice(&wire);
    *ct_len = wire.len();
    0
}

#[no_mangle]
pub unsafe extern "C" fn sovereign_kem_decapsulate(
    suite_id: u8,
    ct: *const u8,
    ct_len: usize,
    sec: *const u8,
    sec_len: usize,
    dek32_out: *mut u8,
) -> i32 {
    if SuiteId::from_u8(suite_id).is_err() {
        return -2;
    }
    if ct.is_null() || ct_len < 88 || sec.is_null() || sec_len < 64 || dek32_out.is_null() {
        return -1;
    }
    let wire = slice::from_raw_parts(ct, ct_len);
    let s = slice::from_raw_parts(sec, sec_len);

    let c_sec: [u8; 32] = s[0..32].try_into().unwrap();
    let p_sec_bytes: [u8; 32] = s[32..64].try_into().unwrap();
    let c_pub = X25519Pub::from(&X25519Sec::from(c_sec));
    let p_pub = X25519Pub::from(&X25519Sec::from(p_sec_bytes));
    let mut pub_buf = [0u8; 64];
    pub_buf[0..32].copy_from_slice(c_pub.as_bytes());
    pub_buf[32..64].copy_from_slice(p_pub.as_bytes());
    let key_ref = *blake3::hash(&pub_buf).as_bytes();

    let c_eph: [u8; 32] = wire[0..32].try_into().unwrap();
    let p_eph: [u8; 32] = wire[32..64].try_into().unwrap();
    let nonce24: [u8; 24] = wire[64..88].try_into().unwrap();
    let wrapped = &wire[88..];

    let pqc_shared = X25519Sec::from(p_sec_bytes).diffie_hellman(&X25519Pub::from(p_eph));
    let Ok(dek) = hybrid_x25519_unwrap_dek(&c_sec, &key_ref, &c_eph, pqc_shared.as_bytes(), &nonce24, wrapped) else {
        return -7;
    };

    slice::from_raw_parts_mut(dek32_out, 32).copy_from_slice(&dek);
    0
}
