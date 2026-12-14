//! Unkeyed BLAKE3-256 for short AWS resource identifiers. Only a single
//! chunk is supported. Protocol revisions and image checks use v1 Digest.
use crate::{Failure, Result};

pub fn hash(name: &str) -> Result<String> {
    if name.is_empty() || name.len() > 1024 {
        return Err(Failure::Incomplete);
    }
    Ok(blake3::hash(name.as_bytes()).to_hex().to_string())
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
    assert_eq!(hash(""), Err(Failure::Incomplete));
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
