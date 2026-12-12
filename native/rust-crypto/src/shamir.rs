/// Information-theoretically secure GF(256) Shamir's Secret Sharing and
/// Proactive Secret Sharing (PSS) refresh without altering the master secret.

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    pub x: u8,
    pub y: Vec<u8>,
}

pub fn split(secret: &[u8], threshold: u8, total_shares: u8, rng_bytes: &[u8]) -> Result<Vec<Share>, &'static str> {
    if secret.is_empty() || threshold < 1 || total_shares < threshold {
        return Err("Invalid Shamir parameters");
    }
    let needed_rand = secret.len() * (threshold as usize - 1);
    if rng_bytes.len() < needed_rand {
        return Err("Insufficient random bytes");
    }

    let mut shares: Vec<Share> = (1..=total_shares)
        .map(|x| Share { x, y: Vec::with_capacity(secret.len()) })
        .collect();

    let mut rand_idx = 0;
    for &byte in secret {
        let mut coeffs = Vec::with_capacity(threshold as usize);
        coeffs.push(byte);
        for _ in 1..threshold {
            coeffs.push(rng_bytes[rand_idx]);
            rand_idx += 1;
        }
        for share in &mut shares {
            share.y.push(eval_poly(&coeffs, share.x));
        }
    }

    Ok(shares)
}

pub fn combine(shares: &[Share]) -> Result<Vec<u8>, &'static str> {
    if shares.is_empty() {
        return Err("At least one share is required");
    }
    let len = shares[0].y.len();
    if shares.iter().any(|s| s.x == 0 || s.y.len() != len) {
        return Err("Invalid share length or x-coordinate");
    }

    let mut secret = Vec::with_capacity(len);
    for byte_idx in 0..len {
        let mut acc = 0u8;
        for (i, si) in shares.iter().enumerate() {
            let mut lagrange = 1u8;
            for (j, sj) in shares.iter().enumerate() {
                if i == j {
                    continue;
                }
                let den = sj.x ^ si.x;
                lagrange = gf_mul(lagrange, gf_mul(sj.x, gf_inv(den)?));
            }
            acc ^= gf_mul(si.y[byte_idx], lagrange);
        }
        secret.push(acc);
    }

    Ok(secret)
}

pub fn refresh_pss(shares: &[Share], threshold: u8, rng_bytes: &[u8]) -> Result<Vec<Share>, &'static str> {
    if shares.is_empty() || threshold < 1 {
        return Err("Invalid PSS parameters");
    }
    let len = shares[0].y.len();
    let needed_rand = len * (threshold as usize - 1);
    if rng_bytes.len() < needed_rand {
        return Err("Insufficient random bytes for PSS refresh");
    }

    let mut refreshed: Vec<Share> = shares
        .iter()
        .map(|s| Share { x: s.x, y: Vec::with_capacity(len) })
        .collect();

    let mut rand_idx = 0;
    for byte_idx in 0..len {
        let mut delta_coeffs = Vec::with_capacity(threshold as usize);
        delta_coeffs.push(0u8); // f(0) = 0 preserves master secret
        for _ in 1..threshold {
            delta_coeffs.push(rng_bytes[rand_idx]);
            rand_idx += 1;
        }
        for (idx, orig) in shares.iter().enumerate() {
            let delta = eval_poly(&delta_coeffs, orig.x);
            refreshed[idx].y.push(orig.y[byte_idx] ^ delta);
        }
    }

    Ok(refreshed)
}

fn eval_poly(coeffs: &[u8], x: u8) -> u8 {
    let mut y = 0u8;
    for &c in coeffs.iter().rev() {
        y = gf_mul(y, x) ^ c;
    }
    y
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1B;
        }
        b >>= 1;
    }
    res
}

fn gf_inv(a: u8) -> Result<u8, &'static str> {
    if a == 0 {
        return Err("Division by zero in GF(256)");
    }
    let mut res = 1u8;
    let mut base = a;
    let mut exp = 254u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shamir_and_pss_refresh_preserve_secret() {
        let secret = b"sovereign-master-recovery-key-32";
        let rng = vec![0x42u8; secret.len() * 4];
        let shares = split(secret, 3, 5, &rng).unwrap();
        let refreshed = refresh_pss(&shares, 3, &vec![0x99u8; secret.len() * 4]).unwrap();

        assert_ne!(shares[0].y, refreshed[0].y);
        assert_eq!(combine(&refreshed[0..3]).unwrap(), secret);
        assert_eq!(combine(&refreshed[2..5]).unwrap(), secret);
    }
}
