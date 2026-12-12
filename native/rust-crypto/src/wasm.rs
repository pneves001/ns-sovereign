use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn sovereign_blake3_wasm(input: &[u8]) -> Vec<u8> {
    blake3::hash(input).as_bytes().to_vec()
}
