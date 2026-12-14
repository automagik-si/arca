//! Unkeyed BLAKE3-256 for short AWS resource identifiers. Only a single
//! chunk is supported. Protocol revisions and image checks use v1 Digest.
use crate::{Failure, Result};

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const START: u32 = 1;
const END: u32 = 2;
const ROOT: u32 = 8;

fn mix(v: &mut [u32; 16], [a, b, c, d]: [usize; 4], x: u32, y: u32) {
    for (word, high, low) in [(x, 16, 12), (y, 8, 7)] {
        v[a] = v[a].wrapping_add(v[b]).wrapping_add(word);
        v[d] = (v[d] ^ v[a]).rotate_right(high);
        v[c] = v[c].wrapping_add(v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(low);
    }
}

pub fn hash(name: &str) -> Result<String> {
    if name.is_empty() || name.len() > 1024 {
        return Err(Failure::Incomplete);
    }
    let mut cv = IV;
    let blocks = name.as_bytes().chunks(64);
    let count = blocks.len();
    for (index, block) in blocks.enumerate() {
        let mut v = [0; 16];
        v[..8].copy_from_slice(&cv);
        v[8..12].copy_from_slice(&IV[..4]);
        v[14] = block.len() as u32;
        if index == 0 {
            v[15] |= START;
        }
        if index + 1 == count {
            v[15] |= END | ROOT;
        }
        let mut m = [0; 16];
        for (slot, bytes) in m.iter_mut().zip(block.chunks(4)) {
            let mut word = [0; 4];
            word[..bytes.len()].copy_from_slice(bytes);
            *slot = u32::from_le_bytes(word);
        }
        for _ in 0..7 {
            for (lanes, pair) in [
                [0, 4, 8, 12],
                [1, 5, 9, 13],
                [2, 6, 10, 14],
                [3, 7, 11, 15],
                [0, 5, 10, 15],
                [1, 6, 11, 12],
                [2, 7, 8, 13],
                [3, 4, 9, 14],
            ]
            .into_iter()
            .zip(m.chunks_exact(2))
            {
                mix(&mut v, lanes, pair[0], pair[1]);
            }
            m = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8].map(|i| m[i]);
        }
        cv = std::array::from_fn(|i| v[i] ^ v[i + 8]);
    }
    Ok(hex::encode(cv.map(u32::to_le_bytes).as_flattened()))
}

#[test]
fn short_identifier() {
    assert_eq!(
        hash("abc").as_deref(),
        Ok("6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85")
    );
}

#[test]
fn block_and_chunk_boundaries() {
    // Cross-checked against the workspace BLAKE3 implementation.
    for (len, expected) in [
        (
            64,
            "472c51290d607f100d2036fdcedd7590bba245e9adeb21364a063b7bb4ca81c7",
        ),
        (
            65,
            "f345679d9055e53939e92c04ff4f6c9d824b849810d4b598f54baa23336cde99",
        ),
        (
            1024,
            "5a1c9e5d85d9898297037e8e24f69bb0e604a84c91c3b3ef4784a374812900d9",
        ),
    ] {
        assert_eq!(hash(&"a".repeat(len)).as_deref(), Ok(expected));
    }
    assert_eq!(hash(&"a".repeat(1025)), Err(Failure::Incomplete));
}
