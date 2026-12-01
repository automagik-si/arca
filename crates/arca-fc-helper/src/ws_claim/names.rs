//! The names the commands take and the kernel strings they read: service ids, fence tokens, targets and the family of
//! a service's images, map tokens in a mapping's option string, and the kernel's disk `remove` events.

use super::{TOKEN_OPTION, WS_POOL};

/// The lowercase RFC 4648 base32 alphabet an incarnation is written in.
const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

pub(crate) fn lower_hex(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A workspace's service id as the helper takes it: 32 lowercase hex digits.
pub fn svc_ok(svc: &str) -> Result<String, String> {
    if svc.len() == 32 && lower_hex(svc) {
        Ok(svc.to_string())
    } else {
        Err(format!("{svc:?} is not a workspace id"))
    }
}

/// A fence token as the helper takes it: 32 lowercase hex digits.
pub fn token_ok(token: &str) -> Result<String, String> {
    if token.len() == 32 && lower_hex(token) {
        Ok(token.to_string())
    } else {
        Err("that is not a fence token".to_string())
    }
}

fn tenant_ok(id: &str) -> bool {
    id.len() == 8
        && id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || (b'2'..=b'7').contains(&byte))
}

fn base32(bytes: &[u8; 16]) -> String {
    let (mut text, mut bits, mut held) = (String::with_capacity(26), 0u32, 0u32);
    for &byte in bytes {
        held = (held << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            text.push(char::from(BASE32[((held >> bits) & 31) as usize]));
        }
        held &= (1 << bits) - 1;
    }
    text.push(char::from(BASE32[((held << (5 - bits)) & 31) as usize]));
    text
}

/// The 16 bytes of 26 base32 characters, when they are that.
fn unbase32(text: &str) -> Option<[u8; 16]> {
    if text.len() != 26 {
        return None;
    }
    let (mut bytes, mut at, mut bits, mut held) = ([0u8; 16], 0, 0u32, 0u32);
    for letter in text.bytes() {
        let value = BASE32.iter().position(|known| *known == letter)?;
        held = (held << 5) | value as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            *bytes.get_mut(at)? = (held >> bits) as u8;
            at += 1;
            held &= (1 << bits) - 1;
        }
    }
    Some(bytes)
}

/// Whether `incarnation` is one: 26 base32 characters that decode to 16 bytes and encode back to the same text.
fn incarnation_ok(incarnation: &str) -> bool {
    unbase32(incarnation).is_some_and(|bytes| base32(&bytes) == incarnation)
}

/// Workspace `svc`'s volume image `image`: `custom_arcak-t-<tenant>_ws-<svc>-<incarnation>.block`, the volume name
/// being 62 bytes, and nothing else: no other image of the pool can be named.
pub fn image_ok(svc: &str, image: &str) -> Result<String, String> {
    let refused = || format!("{image:?} is not a volume image of workspace {svc}");
    svc_ok(svc).map_err(|_| refused())?;
    let (tenant, volume) = image
        .strip_prefix("custom_arcak-t-")
        .and_then(|rest| rest.strip_suffix(".block"))
        .and_then(|rest| rest.split_once('_'))
        .ok_or_else(refused)?;
    let incarnation = volume
        .strip_prefix("ws-")
        .and_then(|rest| rest.strip_prefix(svc))
        .and_then(|rest| rest.strip_prefix('-'))
        .ok_or_else(refused)?;
    if tenant_ok(tenant) && volume.len() == 62 && incarnation_ok(incarnation) {
        Ok(image.to_string())
    } else {
        Err(refused())
    }
}

/// A target: one workspace volume, the service, the pool and the image, each checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub svc: String,
    pub pool: String,
    pub image: String,
}

/// The target `svc`, `pool`, `image`: pool `incus` and the image one of the service's ([`image_ok`]).
pub fn target_ok(svc: &str, pool: &str, image: &str) -> Result<Target, String> {
    let svc = svc_ok(svc)?;
    if pool != WS_POOL {
        return Err(format!("{pool:?} is not the workspace pool {WS_POOL:?}"));
    }
    Ok(Target {
        image: image_ok(&svc, image)?,
        svc,
        pool: pool.to_string(),
    })
}

/// Whether image `name` is in workspace `svc`'s family: `custom_<project>_ws-<svc>-<anything>.block` or
/// `custom_<project>_ws-<svc>.block`, whatever the project. Broader than [`image_ok`] on purpose: it is what counts as
/// a mapping of the workspace, never what may be mapped.
pub fn in_family(svc: &str, name: &str) -> bool {
    let Some(rest) = name
        .strip_prefix("custom_")
        .and_then(|rest| rest.strip_suffix(".block"))
    else {
        return false;
    };
    let marker = format!("_ws-{svc}");
    rest.match_indices(&marker).any(|(at, _)| {
        let after = &rest[at + marker.len()..];
        at > 0 && (after.is_empty() || after.starts_with('-'))
    })
}

/// 128 random bits as 32 hex digits: a map token or a fence token.
pub(crate) fn random_token() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    let filled = rustix::rand::getrandom(&mut bytes, rustix::rand::GetRandomFlags::empty())
        .map_err(|error| format!("the random source: {error}"))?;
    if filled != bytes.len() {
        return Err("the random source gave too few bytes".to_string());
    }
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// The map tokens in a mapping's option string (`config_info`: monitors, options, pool, image, snapshot): each exact
/// comma field `crush_location=arcaws:<token>` of the options.
pub fn map_tokens(config: &str) -> Vec<String> {
    config
        .split_whitespace()
        .nth(1)
        .map(|options| {
            options
                .split(',')
                .filter_map(|field| field.strip_prefix(TOKEN_OPTION))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// One kernel event, if it is a block disk `rbd<N>`'s `remove`: its number and disk sequence number.
pub fn parse_uevent(message: &[u8]) -> Option<(u32, Option<u64>)> {
    let fields = message.split(|byte| *byte == 0).skip(1);
    let (mut action, mut subsystem, mut devtype, mut name, mut diskseq) =
        (None, None, None, None, None);
    for field in fields {
        let Ok(field) = std::str::from_utf8(field) else {
            continue;
        };
        match field.split_once('=') {
            Some(("ACTION", value)) => action = Some(value),
            Some(("SUBSYSTEM", value)) => subsystem = Some(value),
            Some(("DEVTYPE", value)) => devtype = Some(value),
            Some(("DEVNAME", value)) => name = Some(value),
            Some(("DISKSEQ", value)) => diskseq = Some(value),
            _ => {}
        }
    }
    let number = rbd_number(name?)?;
    if action? != "remove" || subsystem? != "block" || devtype? != "disk" {
        return None;
    }
    Some((number, diskseq.and_then(|diskseq| diskseq.parse().ok())))
}

/// The number of disk name `rbd<digits>`.
pub(crate) fn rbd_number(name: &str) -> Option<u32> {
    name.strip_prefix("rbd")
        .filter(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))?
        .parse()
        .ok()
}
