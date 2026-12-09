//! A bounded tar reader and a canonical ustar/PAX writer for OCI changesets.

use std::collections::BTreeMap;
use std::io::{self, BufRead, Seek, SeekFrom, Write};
use std::sync::Arc;

const BLOCK: usize = 512;
const MAX_EXTENSION: u64 = 1 << 20;
const SIZE_MAX: u64 = 0o77_777_777_777;
const ID_MAX: u64 = 0o7_777_777;

type Pax = BTreeMap<Vec<u8>, Arc<[u8]>>;

#[derive(Clone, Copy)]
pub(super) enum OwnerNames {
    Preserve,
    Omit,
}

pub(super) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(Clone)]
pub(super) struct Entry {
    pub name: Vec<u8>,
    pub link: Vec<u8>,
    pub kind: u8,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub offset: u64,
    uname: Arc<[u8]>,
    gname: Arc<[u8]>,
    major: u64,
    minor: u64,
    xattrs: Pax,
}

impl Entry {
    pub fn directory() -> Self {
        Self {
            kind: b'5',
            mode: 0o755,
            ..Self::empty()
        }
    }

    fn empty() -> Self {
        Self {
            name: Vec::new(),
            link: Vec::new(),
            kind: b'0',
            mode: 0,
            uid: 0,
            gid: 0,
            size: 0,
            offset: 0,
            uname: Arc::default(),
            gname: Arc::default(),
            major: 0,
            minor: 0,
            xattrs: Pax::new(),
        }
    }

    pub fn metadata_size(&self) -> usize {
        self.name.len()
            + self.link.len()
            + self.uname.len()
            + self.gname.len()
            + self
                .xattrs
                .iter()
                .map(|(key, value)| key.len() + value.len() + 64)
                .sum::<usize>()
    }
}

fn number(field: &[u8]) -> io::Result<u64> {
    if field[0] & 0x80 != 0 {
        if field[0] & 0x40 != 0 {
            return Err(invalid("negative OCI tar number"));
        }
        return field[1..]
            .iter()
            .try_fold(u64::from(field[0] & 0x7f), |n, &byte| {
                n.checked_mul(256)
                    .and_then(|n| n.checked_add(u64::from(byte)))
                    .ok_or(invalid("OCI tar number overflows"))
            });
    }
    let digits = field.trim_ascii_start();
    let digits = digits.strip_suffix(&[0]).unwrap_or(digits);
    let digits = digits.trim_ascii_end();
    let end = digits
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(digits.len());
    if !digits[end..].iter().all(|&b| b == 0 || b == b' ') {
        return Err(invalid("invalid OCI tar octal number"));
    }
    let digits = digits[..end].trim_ascii_end();
    if digits.is_empty() {
        return Ok(0);
    }
    std::str::from_utf8(digits)
        .ok()
        .filter(|digits| digits.bytes().all(|byte| matches!(byte, b'0'..=b'7')))
        .and_then(|digits| u64::from_str_radix(digits, 8).ok())
        .ok_or(invalid("invalid OCI tar octal number"))
}

fn decimal(field: &[u8]) -> io::Result<u64> {
    std::str::from_utf8(field)
        .ok()
        .filter(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|digits| digits.parse().ok())
        .ok_or(invalid("invalid OCI PAX decimal number"))
}

fn field(bytes: &[u8]) -> &[u8] {
    bytes.split(|&byte| byte == 0).next().unwrap_or_default()
}

fn path_field(bytes: &[u8]) -> io::Result<&[u8]> {
    let value = field(bytes);
    if bytes[value.len()..].iter().any(|&byte| byte != 0) {
        return Err(invalid("NUL in OCI tar path"));
    }
    Ok(value)
}

fn xattr(key: &[u8]) -> bool {
    [b"SCHILY.xattr.".as_slice(), b"LIBARCHIVE.xattr."]
        .iter()
        .any(|prefix| {
            key.strip_prefix(*prefix)
                .is_some_and(|name| !name.is_empty() && !name.contains(&0))
        })
}

fn read_pax(mut data: &[u8], pax: &mut Pax) -> io::Result<()> {
    while !data.is_empty() {
        let space = data
            .iter()
            .position(|&b| b == b' ')
            .ok_or(invalid("invalid OCI PAX length"))?;
        let length = usize::try_from(decimal(&data[..space])?)
            .map_err(|_| invalid("OCI PAX length overflows"))?;
        let record = data
            .get(space + 1..length)
            .and_then(|part| part.strip_suffix(b"\n"))
            .ok_or(invalid("invalid OCI PAX record length"))?;
        let equals = record
            .iter()
            .position(|&b| b == b'=')
            .ok_or(invalid("invalid OCI PAX record"))?;
        let (key, value) = (&record[..equals], &record[equals + 1..]);
        if key.starts_with(b"GNU.sparse.") || (key == b"SCHILY.filetype" && value == b"sparse") {
            return Err(invalid("sparse OCI tar entries are unsupported"));
        }
        if matches!(
            key,
            b"path" | b"linkpath" | b"size" | b"uid" | b"gid" | b"uname" | b"gname"
        ) || xattr(key)
        {
            pax.insert(key.to_vec(), Arc::from(value));
        }
        data = &data[length..];
    }
    Ok(())
}

fn check_pax_size(pax: &Pax) -> io::Result<()> {
    if pax
        .iter()
        .map(|(key, value)| key.len() + value.len() + 64)
        .sum::<usize>() as u64
        > MAX_EXTENSION
    {
        return Err(invalid("OCI PAX metadata exceeds byte limit"));
    }
    Ok(())
}

pub(super) struct Reader<R> {
    input: R,
    length: u64,
    position: u64,
    global: Pax,
}

impl<R: BufRead + Seek> Reader<R> {
    pub fn new(input: R, length: u64) -> Self {
        Self {
            input,
            length,
            position: 0,
            global: Pax::new(),
        }
    }

    fn body_end(&self, size: u64) -> io::Result<u64> {
        size.checked_add(BLOCK as u64 - 1)
            .map(|size| size / BLOCK as u64 * BLOCK as u64)
            .and_then(|padded| self.position.checked_add(padded))
            .filter(|&end| end <= self.length)
            .ok_or(invalid("truncated OCI tar member"))
    }

    pub fn next(&mut self, extensions_left: &mut usize) -> io::Result<Option<Entry>> {
        let mut local = Pax::new();
        let mut pending = false;
        loop {
            let mut header = [0; BLOCK];
            self.input.read_exact(&mut header)?;
            self.position += BLOCK as u64;
            if header == [0; BLOCK] {
                self.input.read_exact(&mut header)?;
                if pending || header != [0; BLOCK] {
                    return Err(invalid("invalid OCI tar end marker"));
                }
                loop {
                    let remainder = self.input.fill_buf()?;
                    if remainder.is_empty() {
                        return Ok(None);
                    }
                    if remainder.iter().any(|&byte| byte != 0) {
                        return Err(invalid("unexpected data after OCI tar end marker"));
                    }
                    let len = remainder.len();
                    self.input.consume(len);
                }
            }
            if number(&header[148..156])? != checksum(&header) {
                return Err(invalid("invalid OCI tar checksum"));
            }
            let kind = header[156];
            if matches!(kind, b'x' | b'g' | b'L' | b'K') {
                *extensions_left = extensions_left
                    .checked_sub(1)
                    .ok_or(invalid("OCI tar exceeds entry limit"))?;
                let size = number(&header[124..136])?;
                if size > MAX_EXTENSION {
                    return Err(invalid("OCI tar extension exceeds byte limit"));
                }
                let end = self.body_end(size)?;
                let mut data = vec![0; size as usize];
                self.input.read_exact(&mut data)?;
                match kind {
                    b'g' => {
                        read_pax(&data, &mut self.global)?;
                        self.global.retain(|_, value| !value.is_empty());
                        check_pax_size(&self.global)?;
                    }
                    b'x' => read_pax(&data, &mut local)?,
                    b'L' => {
                        local.insert(b"path".to_vec(), Arc::from(path_field(&data)?));
                    }
                    b'K' => {
                        local.insert(b"linkpath".to_vec(), Arc::from(path_field(&data)?));
                    }
                    _ => unreachable!(),
                }
                check_pax_size(&local)?;
                pending |= kind != b'g';
                self.input.seek(SeekFrom::Start(end))?;
                self.position = end;
                continue;
            }

            let pax = |key: &[u8]| {
                local
                    .get(key)
                    .or_else(|| self.global.get(key))
                    .filter(|value| !value.is_empty())
            };
            let size = match pax(b"size") {
                Some(value) => decimal(value)?,
                None => number(&header[124..136])?,
            };
            let end = self.body_end(size)?;
            let mut entry = Entry::empty();
            entry.kind = match kind {
                0 | b'0' | b'7' => b'0',
                b'1'..=b'6' => kind,
                _ => return Err(invalid("unsupported OCI tar member type")),
            };
            if size != 0 && entry.kind != b'0' {
                return Err(invalid("unexpected data in non-regular OCI tar member"));
            }
            entry.name = if let Some(value) = pax(b"path") {
                value.to_vec()
            } else {
                let base = path_field(&header[..100])?;
                let mut name = Vec::new();
                if header[257..263] == *b"ustar\0" {
                    let prefix = path_field(&header[345..500])?;
                    if !prefix.is_empty() {
                        name.extend_from_slice(prefix);
                        name.push(b'/');
                    }
                }
                name.extend_from_slice(base);
                name
            };
            if matches!(entry.kind, b'1' | b'2') {
                entry.link = match pax(b"linkpath") {
                    Some(value) => value.to_vec(),
                    None => path_field(&header[157..257])?.to_vec(),
                };
            }
            let id = |key: &[u8], base: &[u8]| -> io::Result<u32> {
                let value = match pax(key) {
                    Some(value) => decimal(value)?,
                    None => number(base)?,
                };
                u32::try_from(value).map_err(|_| invalid("OCI tar owner ID overflows"))
            };
            entry.uid = id(b"uid", &header[108..116])?;
            entry.gid = id(b"gid", &header[116..124])?;
            entry.mode = (number(&header[100..108])? & 0o7777) as u32;
            entry.uname = pax(b"uname")
                .cloned()
                .unwrap_or_else(|| Arc::from(field(&header[265..297])));
            entry.gname = pax(b"gname")
                .cloned()
                .unwrap_or_else(|| Arc::from(field(&header[297..329])));
            if matches!(entry.kind, b'3' | b'4') {
                entry.major = number(&header[329..337])?;
                entry.minor = number(&header[337..345])?;
            }
            for (key, value) in self.global.iter().chain(&local) {
                if xattr(key) {
                    if value.is_empty() {
                        entry.xattrs.remove(key);
                    } else {
                        entry.xattrs.insert(key.clone(), Arc::clone(value));
                    }
                }
            }
            entry.size = size;
            entry.offset = self.position;
            self.input.seek(SeekFrom::Start(end))?;
            self.position = end;
            return Ok(Some(entry));
        }
    }
}

fn checksum(header: &[u8; BLOCK]) -> u64 {
    header[..148]
        .iter()
        .chain(&header[156..])
        .map(|&b| u64::from(b))
        .sum::<u64>()
        + 8 * 32
}

fn set_number(field: &mut [u8], value: u64) -> io::Result<()> {
    let digits = field.len() - 1;
    if value < (1 << (3 * digits)) {
        field[..digits].copy_from_slice(format!("{value:0digits$o}").as_bytes());
    } else {
        let bytes = value.to_be_bytes();
        let skip = bytes.len().saturating_sub(field.len());
        let pad = field.len().saturating_sub(bytes.len());
        if bytes[..skip].iter().any(|&byte| byte != 0) || (pad == 0 && bytes[skip] >= 0x40) {
            return Err(invalid("OCI tar number cannot be represented"));
        }
        field[pad..].copy_from_slice(&bytes[skip..]);
        field[0] |= 0x80;
    }
    Ok(())
}

fn append_pax(body: &mut Vec<u8>, key: &[u8], value: &[u8]) {
    let tail = 3 + key.len() + value.len();
    let mut length = tail + 1;
    loop {
        let next = tail + length.ilog10() as usize + 1;
        if next == length {
            break;
        }
        length = next;
    }
    body.extend_from_slice(length.to_string().as_bytes());
    body.push(b' ');
    body.extend_from_slice(key);
    body.push(b'=');
    body.extend_from_slice(value);
    body.push(b'\n');
}

fn path_parts(name: &[u8]) -> Option<(&[u8], &[u8])> {
    if name.len() <= 100 {
        return Some((b"", name));
    }
    name.iter().enumerate().rev().find_map(|(index, &byte)| {
        let suffix = &name[index + 1..];
        (byte == b'/' && index <= 155 && !suffix.is_empty() && suffix.len() <= 100)
            .then_some((&name[..index], suffix))
    })
}

fn header(
    entry: &Entry,
    prefix: &[u8],
    name: &[u8],
    link: &[u8],
    size: u64,
) -> io::Result<[u8; BLOCK]> {
    let mut header = [0; BLOCK];
    header[..name.len()].copy_from_slice(name);
    header[345..345 + prefix.len()].copy_from_slice(prefix);
    header[157..157 + link.len()].copy_from_slice(link);
    set_number(&mut header[100..108], u64::from(entry.mode))?;
    set_number(&mut header[108..116], u64::from(entry.uid))?;
    set_number(&mut header[116..124], u64::from(entry.gid))?;
    set_number(&mut header[124..136], size)?;
    set_number(&mut header[136..148], 0)?;
    header[156] = entry.kind;
    header[257..265].copy_from_slice(b"ustar\x0000");
    header[265..265 + entry.uname.len()].copy_from_slice(&entry.uname);
    header[297..297 + entry.gname.len()].copy_from_slice(&entry.gname);
    set_number(&mut header[329..337], entry.major)?;
    set_number(&mut header[337..345], entry.minor)?;
    let sum = checksum(&header);
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    Ok(header)
}

pub(super) fn write_header(
    output: &mut impl Write,
    name: &[u8],
    entry: &Entry,
    hardlink: Option<&[u8]>,
    owner_names: OwnerNames,
) -> io::Result<u64> {
    let link = hardlink.unwrap_or(&entry.link);
    let size = if hardlink.is_some() { 0 } else { entry.size };
    let mut pax = Vec::new();
    let (prefix, name) = path_parts(name).unwrap_or_else(|| {
        append_pax(&mut pax, b"path", name);
        (b"", b"PaxEntry")
    });
    let link = if link.len() > 100 {
        append_pax(&mut pax, b"linkpath", link);
        b""
    } else {
        link
    };
    let mut entry = entry.clone();
    if hardlink.is_some() {
        entry.kind = b'1';
    }
    let header_size = if size > SIZE_MAX {
        append_pax(&mut pax, b"size", size.to_string().as_bytes());
        0
    } else {
        size
    };
    for (key, id) in [(b"uid", &mut entry.uid), (b"gid", &mut entry.gid)] {
        if u64::from(*id) > ID_MAX {
            append_pax(&mut pax, key, id.to_string().as_bytes());
            *id = 0;
        }
    }
    if matches!(owner_names, OwnerNames::Omit) {
        entry.uname = Arc::default();
        entry.gname = Arc::default();
    }
    for (key, value) in [(b"uname", &mut entry.uname), (b"gname", &mut entry.gname)] {
        if value.len() > 32 || value.contains(&0) {
            append_pax(&mut pax, key, value);
            *value = Arc::default();
        }
    }
    if hardlink.is_none() {
        for (key, value) in &entry.xattrs {
            append_pax(&mut pax, key, value);
        }
    }
    if !pax.is_empty() {
        let meta = Entry {
            kind: b'x',
            ..Entry::empty()
        };
        let len = pax.len() as u64;
        output.write_all(&header(&meta, b"", b"PaxHeader", b"", len)?)?;
        output.write_all(&pax)?;
        pad(output, len)?;
    }
    output.write_all(&header(&entry, prefix, name, link, header_size)?)?;
    Ok(size)
}

pub(super) fn pad(output: &mut impl Write, size: u64) -> io::Result<()> {
    output.write_all(&[0; BLOCK][..(BLOCK - size as usize % BLOCK) % BLOCK])
}

pub(super) fn finish(output: &mut impl Write) -> io::Result<()> {
    output.write_all(&[0; 2 * BLOCK])
}

#[cfg(test)]
pub(super) mod fixture {
    use super::*;

    pub fn member(out: &mut Vec<u8>, kind: u8, name: &[u8], link: &[u8], body: &[u8]) {
        let entry = Entry {
            kind,
            mode: 0o755,
            ..Entry::empty()
        };
        out.extend_from_slice(&header(&entry, b"", name, link, body.len() as u64).unwrap());
        out.extend_from_slice(body);
        pad(out, body.len() as u64).unwrap();
    }

    pub fn pax(out: &mut Vec<u8>, kind: u8, values: &[(&[u8], &[u8])]) {
        let mut body = Vec::new();
        for &(key, value) in values {
            append_pax(&mut body, key, value);
        }
        member(out, kind, b"PaxHeader", b"", &body);
    }
}
