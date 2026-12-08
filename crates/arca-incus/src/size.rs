//! Sizes as Arca reads them. One parser serves every crate that compares a size Incus holds, so the node's plan, the
//! reconciler's grow check and the provider's guard on the write it sends never read one size two ways.

/// Whether `value` is a positive whole number in decimal digits with no leading zero, as Arca writes a count or the
/// number before a size's unit.
pub fn decimal(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes
        .next()
        .is_some_and(|first| matches!(first, b'1'..=b'9'))
        && bytes.all(|b| b.is_ascii_digit())
}

/// The bytes a size string names, as Incus reads its units: `kB` to `EB` are powers of 1000, `KiB` to `EiB` powers of
/// 1024. `None` for a string without one of those units (plain bytes such as `53687091200` included), a number that is
/// not [`decimal`], or a number too large to hold. A budget across many objects, such as the tenants' capacity, may name
/// more than one Incus size holds; one size Incus takes is read with [`incus_size_bytes`].
pub fn size_bytes(value: &str) -> Option<u128> {
    const UNITS: [(&str, u128); 13] = [
        ("KiB", 1 << 10),
        ("MiB", 1 << 20),
        ("GiB", 1 << 30),
        ("TiB", 1 << 40),
        ("PiB", 1 << 50),
        ("EiB", 1 << 60),
        ("kB", 1_000),
        ("MB", 1_000_000),
        ("GB", 1_000_000_000),
        ("TB", 1_000_000_000_000),
        ("PB", 1_000_000_000_000_000),
        ("EB", 1_000_000_000_000_000_000),
        ("B", 1),
    ];
    let (number, scale) = UNITS
        .iter()
        .find_map(|(unit, scale)| Some((value.strip_suffix(unit)?, *scale)))?;
    if !decimal(number) {
        return None;
    }
    number.parse::<u128>().ok()?.checked_mul(scale)
}

/// The bytes of one size Incus takes, such as a volume's `size`: [`size_bytes`], and `None` above [`MAX_INCUS_BYTES`],
/// which Incus refuses.
pub fn incus_size_bytes(value: &str) -> Option<u128> {
    size_bytes(value).filter(|bytes| *bytes <= MAX_INCUS_BYTES)
}

/// The largest size Incus takes: it holds a size as signed 64-bit bytes (`ParseByteSizeString` in Incus 7.6.0's
/// `shared/units/units.go`) and refuses any larger one, so `8EiB` is already too large.
pub const MAX_INCUS_BYTES: u128 = i64::MAX as u128;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units_are_read_as_incus_reads_them_and_plain_bytes_are_not() {
        assert_eq!(size_bytes("10GiB"), Some(10 << 30));
        assert_eq!(size_bytes("1GB"), Some(1_000_000_000));
        assert_eq!(size_bytes("1024MiB"), size_bytes("1GiB"));
        assert_eq!(size_bytes("5B"), Some(5));
        for refused in [
            "53687091200",
            "0GiB",
            "010GiB",
            "GiB",
            "",
            "10 GiB",
            "-1GiB",
            "10gib",
        ] {
            assert_eq!(size_bytes(refused), None, "{refused}");
        }
        assert_eq!(size_bytes("99999999999999999999999EiB"), None);
    }

    #[test]
    fn a_budget_may_name_more_than_one_incus_size_holds() {
        assert_eq!(size_bytes("8EiB"), Some(8 << 60));
        assert_eq!(size_bytes("10EB"), Some(10_000_000_000_000_000_000));
        assert_eq!(
            size_bytes("18446744073709551616B"),
            Some(u128::from(u64::MAX) + 1)
        );
        assert_eq!(size_bytes("99999999999999999999999EiB"), None);
    }

    #[test]
    fn one_size_above_what_incus_holds_in_signed_64_bit_bytes_is_refused() {
        assert_eq!(MAX_INCUS_BYTES, 9_223_372_036_854_775_807);
        assert_eq!(incus_size_bytes("7EiB"), Some(7 << 60));
        assert_eq!(incus_size_bytes("9EB"), Some(9_000_000_000_000_000_000));
        assert_eq!(
            incus_size_bytes("9223372036854775807B"),
            Some(MAX_INCUS_BYTES)
        );
        assert_eq!(incus_size_bytes("10GiB"), size_bytes("10GiB"));
        for refused in [
            "8EiB",
            "10EB",
            "9223372036854775808B",
            "8192PiB",
            "18446744073709551616B",
            "99999999999999999999999EiB",
            "53687091200",
            "0GiB",
        ] {
            assert_eq!(incus_size_bytes(refused), None, "{refused}");
        }
    }
}
