//! Text validation for advertised service endpoints.
#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, Ipv6Addr};

/// Parses a DNS name, IPv4 address, or bracketed IPv6 address with a nonzero port.
/// Rejects loopback and unspecified addresses and folds IPv4-mapped IPv6 addresses.
pub fn canonical_routable_endpoint(endpoint: &str) -> Option<String> {
    let (host, port) = endpoint.rsplit_once(':')?;
    if port.starts_with('0') || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let port = port.parse::<u16>().ok()?;
    let host = if let Some(ip) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        let ip = ip.parse::<Ipv6Addr>().ok()?;
        match ip.to_ipv4_mapped() {
            Some(ip) => routable_ipv4(ip)?,
            None if ip.is_unspecified() || ip.is_loopback() => return None,
            None => format!("[{ip}]"),
        }
    } else if host
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        routable_ipv4(host.parse().ok()?)?
    } else {
        let host = host.to_ascii_lowercase();
        if host.len() > 253
            || !host.split('.').all(valid_dns_label)
            || host == "localhost"
            || host.ends_with(".localhost")
        {
            return None;
        }
        host
    };
    Some(format!("{host}:{port}"))
}

fn routable_ipv4(ip: Ipv4Addr) -> Option<String> {
    (!ip.is_unspecified() && !ip.is_loopback()).then(|| ip.to_string())
}

fn valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}
