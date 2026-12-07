//! Raw LZ4 blocks. The enclosing protocol supplies the uncompressed length.
#![forbid(unsafe_code)]

use std::fmt;

const MIN_MATCH: usize = 4;
const LAST_LITERALS: usize = 5;
const MATCH_LIMIT: usize = 12;
const HASH_BITS: u32 = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lz4Error {
    Truncated,
    InvalidOffset,
    InvalidEnd,
    OutputLimit,
}

impl fmt::Display for Lz4Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated LZ4 block",
            Self::InvalidOffset => "invalid LZ4 match offset",
            Self::InvalidEnd => "invalid LZ4 final sequence",
            Self::OutputLimit => "LZ4 output exceeds its limit",
        })
    }
}

impl std::error::Error for Lz4Error {}

fn extra_length(out: &mut Vec<u8>, len: usize) {
    if let Some(extra) = len.checked_sub(15) {
        out.resize(out.len() + extra / 255, 255);
        out.push((extra % 255) as u8);
    }
}

fn emit(out: &mut Vec<u8>, literals: &[u8], reference: Option<(u16, usize)>) {
    let match_len = reference.map_or(0, |(_, len)| len - MIN_MATCH);
    out.push((literals.len().min(15) as u8) << 4 | match_len.min(15) as u8);
    extra_length(out, literals.len());
    out.extend_from_slice(literals);
    if let Some((offset, _)) = reference {
        out.extend_from_slice(&offset.to_le_bytes());
        extra_length(out, match_len);
    }
}

pub fn compress(input: &[u8]) -> Vec<u8> {
    let mut positions = [usize::MAX; 1 << HASH_BITS];
    let mut out = Vec::new();
    let (mut anchor, mut pos) = (0, 0);
    while input.len() >= MATCH_LIMIT && pos <= input.len() - MATCH_LIMIT {
        let key = &input[pos..pos + MIN_MATCH];
        let word = u32::from_le_bytes(key.try_into().expect("four-byte key"));
        let hash = (word.wrapping_mul(0x9e37_79b1) >> (32 - HASH_BITS)) as usize;
        let prior = std::mem::replace(&mut positions[hash], pos);
        if let Some(distance) = pos.checked_sub(prior).and_then(|n| u16::try_from(n).ok())
            && &input[prior..prior + MIN_MATCH] == key
        {
            let mut end = pos + MIN_MATCH;
            while end < input.len() - LAST_LITERALS && input[end] == input[end - distance as usize]
            {
                end += 1;
            }
            emit(&mut out, &input[anchor..pos], Some((distance, end - pos)));
            (anchor, pos) = (end, end);
        } else {
            pos += 1;
        }
    }
    emit(&mut out, &input[anchor..], None);
    out
}

fn length(input: &mut &[u8], nibble: usize, limit: usize) -> Result<usize, Lz4Error> {
    let mut len = nibble;
    if len == 15 {
        loop {
            let (&byte, rest) = input.split_first().ok_or(Lz4Error::Truncated)?;
            *input = rest;
            len = len
                .checked_add(byte as usize)
                .ok_or(Lz4Error::OutputLimit)?;
            if len > limit {
                return Err(Lz4Error::OutputLimit);
            }
            if byte != 255 {
                break;
            }
        }
    }
    if len > limit {
        return Err(Lz4Error::OutputLimit);
    }
    Ok(len)
}

pub fn decompress(mut input: &[u8], max_output_len: usize) -> Result<Vec<u8>, Lz4Error> {
    let mut out = Vec::new();
    let mut last_match = None;
    loop {
        let (&token, rest) = input.split_first().ok_or(Lz4Error::Truncated)?;
        input = rest;
        let count = length(
            &mut input,
            (token >> 4) as usize,
            max_output_len - out.len(),
        )?;
        let (literals, rest) = input.split_at_checked(count).ok_or(Lz4Error::Truncated)?;
        input = rest;
        out.try_reserve(literals.len())
            .map_err(|_| Lz4Error::OutputLimit)?;
        out.extend_from_slice(literals);
        if input.is_empty() {
            if token & 15 != 0
                || last_match
                    .is_some_and(|start| count < LAST_LITERALS || out.len() - start < MATCH_LIMIT)
            {
                return Err(Lz4Error::InvalidEnd);
            }
            return Ok(out);
        }

        let (offset, rest) = input.split_first_chunk::<2>().ok_or(Lz4Error::Truncated)?;
        input = rest;
        let offset = u16::from_le_bytes(*offset) as usize;
        if offset == 0 || offset > out.len() {
            return Err(Lz4Error::InvalidOffset);
        }
        let remaining = (max_output_len - out.len())
            .checked_sub(MIN_MATCH)
            .ok_or(Lz4Error::OutputLimit)?;
        let match_len = length(&mut input, (token & 15) as usize, remaining)? + MIN_MATCH;
        last_match = Some(out.len());
        let start = out.len() - offset;
        out.try_reserve(match_len)
            .map_err(|_| Lz4Error::OutputLimit)?;
        // Copy the existing pattern, then double the available pattern for overlap.
        let mut copied = match_len.min(offset);
        out.extend_from_within(start..start + copied);
        while copied < match_len {
            let step = (offset + copied).min(match_len - copied);
            out.extend_from_within(start..start + step);
            copied += step;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_pages_and_overlap() {
        let mut seed = 5u32;
        for size in [0, 1, 12, 13, 4096, 65536, 1048576] {
            let random: Vec<_> = (0..size)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    seed as u8
                })
                .collect();
            for input in [
                random,
                vec![42; size],
                (0..size).map(|n| (n % 13) as u8).collect(),
            ] {
                assert_eq!(decompress(&compress(&input), size), Ok(input));
            }
        }
        assert!(compress(&[42; 4096]).len() < 35);
        let block = [0x15, b'a', 1, 0, 0x50, b'b', b'c', b'd', b'e', b'f'];
        assert_eq!(decompress(&block, 15).unwrap(), b"aaaaaaaaaabcdef");
    }

    #[test]
    fn rejects_malformed_and_bombs() {
        for bytes in [
            &[][..],
            &[0xf0, 255],
            &[0x10],
            &[0x10, 1, 0],
            &[0x10, 1, 0, 0],
            &[0x10, 1, 2, 0],
            &[0x1f, 1, 1, 0, 255],
            &[0, 9],
            &[1],
            &[0x10, 1, 1, 0, 0],
        ] {
            assert!(decompress(bytes, 1024).is_err(), "{bytes:?}");
        }
        let mut bomb = vec![0x1f, 5, 1, 0];
        bomb.extend([255; 4096]);
        assert_eq!(decompress(&bomb, 4096), Err(Lz4Error::OutputLimit));
        assert_eq!(
            decompress(&compress(&[0; 4096]), 4095),
            Err(Lz4Error::OutputLimit)
        );
    }
}
