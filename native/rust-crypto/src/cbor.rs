use ciborium::value::Value;

/// Encode a ciborium Value using Deterministic CBOR (RFC 8949 Section 4.2)
/// and compute BLAKE3(domain_separator || 0x00 || canonical_cbor_bytes).
pub fn canonical_cbor_bytes(value: &Value) -> Result<Vec<u8>, String> {
    let normalized = sort_maps(value.clone());
    let mut out = Vec::new();
    ciborium::ser::into_writer(&normalized, &mut out).map_err(|e| e.to_string())?;
    Ok(out)
}

pub fn domain_separated_digest(domain_separator: &str, canonical_cbor: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain_separator.as_bytes());
    hasher.update(&[0x00]);
    hasher.update(canonical_cbor);
    *hasher.finalize().as_bytes()
}

fn sort_maps(value: Value) -> Value {
    match value {
        Value::Array(items) => Value::Array(items.into_iter().map(sort_maps).collect()),
        Value::Map(entries) => {
            let mut encoded_entries: Vec<(Vec<u8>, Value, Value)> = entries
                .into_iter()
                .map(|(k, v)| {
                    let norm_k = sort_maps(k);
                    let norm_v = sort_maps(v);
                    let mut k_bytes = Vec::new();
                    let _ = ciborium::ser::into_writer(&norm_k, &mut k_bytes);
                    (k_bytes, norm_k, norm_v)
                })
                .collect();

            encoded_entries.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));

            Value::Map(
                encoded_entries
                    .into_iter()
                    .map(|(_, k, v)| (k, v))
                    .collect(),
            )
        }
        other => other,
    }
}
