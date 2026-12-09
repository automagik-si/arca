//! Streaming gzip framing (RFC 1952) and DEFLATE (RFC 1951).

use std::io::{self, BufRead, Read, Write};

const WINDOW: usize = 32 * 1024;
const MAX_BITS: usize = 15;
const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const CODE_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

const CRC_TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < table.len() {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

fn crc_byte(crc: u32, byte: u8) -> u32 {
    (crc >> 8) ^ CRC_TABLE[usize::from((crc as u8) ^ byte)]
}

fn byte(input: &mut impl Read) -> io::Result<u8> {
    let mut value = [0];
    input.read_exact(&mut value)?;
    Ok(value[0])
}

fn header(input: &mut impl Read) -> io::Result<()> {
    let mut fixed = [0; 10];
    input.read_exact(&mut fixed)?;
    if fixed[..3] != [0x1f, 0x8b, 8] || fixed[3] & 0xe0 != 0 {
        return Err(invalid("invalid gzip header"));
    }
    let flags = fixed[3];
    let mut crc = fixed.into_iter().fold(u32::MAX, crc_byte);
    let mut next = || {
        let value = byte(input)?;
        crc = crc_byte(crc, value);
        Ok::<_, io::Error>(value)
    };
    if flags & 4 != 0 {
        let len = u16::from_le_bytes([next()?, next()?]);
        for _ in 0..len {
            next()?;
        }
    }
    for flag in [8, 16] {
        if flags & flag != 0 {
            while next()? != 0 {}
        }
    }
    if flags & 2 != 0 {
        let expected = u16::from_le_bytes([byte(input)?, byte(input)?]);
        if expected != !crc as u16 {
            return Err(invalid("gzip header CRC mismatch"));
        }
    }
    Ok(())
}

struct Bits<'a, R> {
    input: &'a mut R,
    pending: u32,
    count: u8,
}

impl<R: Read> Bits<'_, R> {
    fn read(&mut self, count: u8) -> io::Result<u32> {
        while self.count < count {
            self.pending |= u32::from(byte(self.input)?) << self.count;
            self.count += 8;
        }
        let value = self.pending & ((1 << count) - 1);
        self.pending >>= count;
        self.count -= count;
        Ok(value)
    }

    fn align(&mut self) {
        // Reads fetch only the bytes they need, so pending never holds a full byte.
        self.pending = 0;
        self.count = 0;
    }
}

/// Canonical codes grouped by bit length, then ordered by symbol number.
struct Huffman {
    counts: [u16; MAX_BITS + 1],
    symbols: [u16; 288],
    max_length: usize,
}

impl Huffman {
    fn new(lengths: &[u8], require_complete: bool) -> io::Result<Self> {
        let mut counts = [0; MAX_BITS + 1];
        for &length in lengths {
            counts[usize::from(length)] += 1;
        }
        counts[0] = 0;
        let max_length = counts.iter().rposition(|&count| count != 0).unwrap_or(0);
        let mut slots = 1i32;
        let mut offsets = [0; MAX_BITS + 1];
        for length in 1..=max_length {
            slots = slots * 2 - i32::from(counts[length]);
            if slots < 0 {
                return Err(invalid("oversubscribed DEFLATE Huffman tree"));
            }
            offsets[length] = offsets[length - 1] + usize::from(counts[length - 1]);
        }
        if slots != 0 && (require_complete || max_length > 1) {
            return Err(invalid("incomplete DEFLATE Huffman tree"));
        }
        let mut symbols = [0; 288];
        for (symbol, &length) in lengths.iter().enumerate() {
            if length != 0 {
                let offset = &mut offsets[usize::from(length)];
                symbols[*offset] = symbol as u16;
                *offset += 1;
            }
        }
        Ok(Self {
            counts,
            symbols,
            max_length,
        })
    }

    fn decode(&self, bits: &mut Bits<'_, impl Read>) -> io::Result<u16> {
        let mut code = 0;
        let mut first = 0;
        let mut offset = 0;
        for &count in &self.counts[1..=self.max_length] {
            // DEFLATE transmits Huffman codes most significant bit first.
            code = (code << 1) | bits.read(1)? as u16;
            if code >= first && code - first < count {
                return Ok(self.symbols[usize::from(offset + code - first)]);
            }
            offset += count;
            first = (first + count) << 1;
        }
        Err(invalid("invalid DEFLATE Huffman code"))
    }
}

fn dynamic(bits: &mut Bits<'_, impl Read>) -> io::Result<(Huffman, Huffman)> {
    let literals = bits.read(5)? as usize + 257;
    let distances = bits.read(5)? as usize + 1;
    let codes = bits.read(4)? as usize + 4;
    if literals > 286 {
        return Err(invalid("invalid DEFLATE literal alphabet size"));
    }
    let mut code_lengths = [0; 19];
    for &symbol in &CODE_ORDER[..codes] {
        code_lengths[symbol] = bits.read(3)? as u8;
    }
    let code_tree = Huffman::new(&code_lengths, true)?;
    let mut lengths = [0; 318];
    let mut index = 0;
    while index < literals + distances {
        let (length, count) = match code_tree.decode(bits)? {
            length @ 0..=15 => (length as u8, 1),
            16 if index != 0 => (lengths[index - 1], 3 + bits.read(2)? as usize),
            17 => (0, 3 + bits.read(3)? as usize),
            18 => (0, 11 + bits.read(7)? as usize),
            _ => return Err(invalid("invalid DEFLATE code length repeat")),
        };
        if index + count > literals + distances {
            return Err(invalid("DEFLATE code length repeat exceeds alphabet"));
        }
        lengths[index..index + count].fill(length);
        index += count;
    }
    if lengths[256] == 0 {
        return Err(invalid("DEFLATE tree has no end-of-block code"));
    }
    Ok((
        Huffman::new(&lengths[..literals], false)?,
        Huffman::new(&lengths[literals..index], false)?,
    ))
}

struct Member<'a, W> {
    output: &'a mut W,
    window: [u8; WINDOW],
    written: u64,
    remaining: u64,
    crc: u32,
}

impl<W: Write> Member<'_, W> {
    fn emit(&mut self, value: u8) -> io::Result<()> {
        if self.written == self.remaining {
            return Err(invalid("uncompressed OCI layer exceeds byte limit"));
        }
        let index = self.written as usize % WINDOW;
        self.window[index] = value;
        self.written += 1;
        self.crc = crc_byte(self.crc, value);
        if index + 1 == WINDOW {
            self.output.write_all(&self.window)?;
        }
        Ok(())
    }

    fn compressed(
        &mut self,
        bits: &mut Bits<'_, impl Read>,
        literals: &Huffman,
        distances: &Huffman,
    ) -> io::Result<()> {
        loop {
            match literals.decode(bits)? {
                literal @ 0..=255 => self.emit(literal as u8)?,
                256 => return Ok(()),
                code @ 257..=285 => {
                    let index = usize::from(code - 257);
                    let extra = if (265..285).contains(&code) {
                        (code - 261) / 4
                    } else {
                        0
                    };
                    let length = u32::from(LENGTH_BASE[index]) + bits.read(extra as u8)?;
                    let code = usize::from(distances.decode(bits)?);
                    let base = *DISTANCE_BASE
                        .get(code)
                        .ok_or(invalid("reserved DEFLATE distance"))?;
                    let extra = (code / 2).saturating_sub(1);
                    let distance = u64::from(u32::from(base) + bits.read(extra as u8)?);
                    if distance > self.written {
                        return Err(invalid("DEFLATE distance precedes the output"));
                    }
                    for _ in 0..length {
                        let value = self.window[(self.written - distance) as usize % WINDOW];
                        self.emit(value)?;
                    }
                }
                _ => return Err(invalid("reserved DEFLATE length")),
            }
        }
    }

    fn inflate(&mut self, input: &mut impl Read) -> io::Result<()> {
        let mut bits = Bits {
            input,
            pending: 0,
            count: 0,
        };
        let mut fixed = None;
        loop {
            let last = bits.read(1)? != 0;
            match bits.read(2)? {
                0 => {
                    bits.align();
                    let length = bits.read(16)? as u16;
                    if bits.read(16)? as u16 != !length {
                        return Err(invalid("invalid DEFLATE stored block length"));
                    }
                    for _ in 0..length {
                        self.emit(byte(bits.input)?)?;
                    }
                }
                1 => {
                    let (literals, distances) = fixed.get_or_insert_with(|| {
                        let mut lengths = [8; 288];
                        lengths[144..256].fill(9);
                        lengths[256..280].fill(7);
                        (
                            Huffman::new(&lengths, true).expect("fixed literal alphabet"),
                            Huffman::new(&[5; 32], true).expect("fixed distance alphabet"),
                        )
                    });
                    self.compressed(&mut bits, literals, distances)?;
                }
                2 => {
                    let (literals, distances) = dynamic(&mut bits)?;
                    self.compressed(&mut bits, &literals, &distances)?;
                }
                _ => return Err(invalid("reserved DEFLATE block type")),
            }
            if last {
                return Ok(());
            }
        }
    }
}

pub(super) fn decode(
    mut input: impl BufRead,
    mut output: impl Write,
    limit: u64,
) -> io::Result<u64> {
    let mut total = 0;
    loop {
        header(&mut input)?;
        let mut member = Member {
            output: &mut output,
            window: [0; WINDOW],
            written: 0,
            remaining: limit - total,
            crc: u32::MAX,
        };
        member.inflate(&mut input)?;
        let mut trailer = [0; 8];
        input.read_exact(&mut trailer)?;
        let crc = u32::from_le_bytes(trailer[..4].try_into().expect("four CRC bytes"));
        let size = u32::from_le_bytes(trailer[4..].try_into().expect("four size bytes"));
        if crc != !member.crc {
            return Err(invalid("gzip data CRC mismatch"));
        }
        if size != member.written as u32 {
            return Err(invalid("gzip size mismatch"));
        }
        member
            .output
            .write_all(&member.window[..member.written as usize % WINDOW])?;
        total += member.written;
        if input.fill_buf()?.is_empty() {
            return Ok(total);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Externally encoded gzip fixtures, one per DEFLATE block type.
    const STORED: &str = "1f8b0800000000000403010c00f3ff73746f72656420626c6f636b94a3243d0c000000";
    const FIXED: &str = concat!(
        "1f8b08000000000004034bcbac484d51c8284d4bcb4dcc5348cac94fce2e5648cc4b51c82f4b2dca",
        "492c28c8cc4b5748ce2fc84c2dd653481b553caa785431b5150300bc86cb5284030000",
    );
    const DYNAMIC: &str = concat!(
        "1f8b0800000000000003edcac90182401000b0bf554c6b22878a32b0ec7a55af7d987752cf436ced",
        "729aa32bf95c62cc575cdb7ddd231f4389fae3dbf1f38e3ea743755dd7755dd7755dd7755dd7755d",
        "d7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7",
        "755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd775",
        "5dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755d",
        "d7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7",
        "755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd775",
        "5dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755dd7755d",
        "d7fda3fb056680c27fc0570100",
    );

    fn bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn stored_fixed_dynamic_and_concatenated_members() {
        let mut combined = Vec::new();
        let mut expected_combined = Vec::new();
        for (kind, encoded, expected) in [
            (0, STORED, b"stored block".to_vec()),
            (
                1,
                FIXED,
                b"fixed huffman blocks and overlapping copies. ".repeat(20),
            ),
            (
                2,
                DYNAMIC,
                b"the quick brown fox jumps over the lazy dog\n".repeat(2000),
            ),
        ] {
            let encoded = bytes(encoded);
            assert_eq!((encoded[10] >> 1) & 3, kind);
            let mut output = Vec::new();
            let length = decode(encoded.as_slice(), &mut output, expected.len() as u64).unwrap();
            assert_eq!(length, expected.len() as u64);
            assert_eq!(output, expected);
            combined.extend(encoded);
            expected_combined.extend(expected);
        }
        let mut output = Vec::new();
        let size = expected_combined.len() as u64;
        assert_eq!(
            decode(combined.as_slice(), &mut output, size).unwrap(),
            size
        );
        assert_eq!(output, expected_combined);
        let error = decode(combined.as_slice(), io::sink(), size - 1).unwrap_err();
        assert!(error.to_string().contains("byte limit"));
    }

    #[test]
    fn validates_optional_gzip_headers() {
        let encoded = bytes(STORED);
        let mut input = encoded[..10].to_vec();
        input[3] = 2 | 4 | 8 | 16;
        input.extend_from_slice(b"\x02\x00exfilename\0comment\0");
        let crc = !input.iter().copied().fold(u32::MAX, crc_byte);
        input.extend_from_slice(&(crc as u16).to_le_bytes());
        input.extend_from_slice(&encoded[10..]);
        let mut output = Vec::new();
        decode(input.as_slice(), &mut output, 12).unwrap();
        assert_eq!(output, b"stored block");
        input[12] ^= 1;
        assert!(
            decode(input.as_slice(), io::sink(), 12)
                .unwrap_err()
                .to_string()
                .contains("header CRC mismatch")
        );
    }

    #[test]
    fn rejects_bad_trailers_and_truncation() {
        let encoded = bytes(FIXED);
        let end = encoded.len();
        for (index, reason) in [(end - 8, "CRC mismatch"), (end - 4, "size mismatch")] {
            let mut corrupt = encoded.clone();
            corrupt[index] ^= 1;
            let error = decode(corrupt.as_slice(), io::sink(), 4096).unwrap_err();
            assert!(error.to_string().contains(reason), "{error}");
        }
        for length in 0..end {
            assert!(
                decode(&encoded[..length], io::sink(), 4096).is_err(),
                "{length}"
            );
        }
    }
}
