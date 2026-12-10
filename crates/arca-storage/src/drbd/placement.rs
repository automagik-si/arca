//! Free-space-aware thin pool placement from live `lvs` reports.

use crate::{CommandRunner, StorageError, VolumeSpec, runner::checked};

use super::NvmeThinPool;

const MALFORMED: StorageError = StorageError::InvalidResponse("malformed lvs thin pool report");

/// Picks the thin pool for a new volume. A hint must name a registered pool.
/// Without a hint the pool with the most free bytes wins, ties going to the
/// lexicographically smallest volume group. `capacity` is `None` on a diskless
/// node, which has no local pools to measure and so needs the hint.
pub(super) fn choose_pool(
    pools: &[NvmeThinPool],
    spec: &VolumeSpec,
    capacity: Option<&dyn CommandRunner>,
) -> Result<NvmeThinPool, StorageError> {
    if let Some(hint) = &spec.pool_hint {
        return pools
            .iter()
            .find(|pool| *hint == pool.vg || *hint == pool.lvm_path())
            .cloned()
            .ok_or(StorageError::InvalidInput("unknown LVM thin pool hint"));
    }
    let runner = capacity.ok_or(StorageError::InvalidInput(
        "diskless DRBD node needs an LVM thin pool hint",
    ))?;
    let free = free_bytes(runner, pools)?;
    let (pool, largest_free) = free
        .into_iter()
        .max_by(|(left, left_free), (right, right_free)| {
            left_free
                .cmp(right_free)
                .then_with(|| right.vg.cmp(&left.vg))
        })
        .ok_or(StorageError::InvalidInput("per-NVMe LVM thin pools"))?;
    if largest_free < spec.size_bytes {
        return Err(StorageError::InsufficientSpace {
            requested: spec.size_bytes,
            largest_free,
        });
    }
    Ok(pool)
}

/// Reads the free data bytes of each pool, in the order given. Every pool must
/// be reported exactly once as an LVM thin pool, or the whole report is refused.
pub(super) fn free_bytes(
    runner: &dyn CommandRunner,
    pools: &[NvmeThinPool],
) -> Result<Vec<(NvmeThinPool, u64)>, StorageError> {
    let paths: Vec<_> = pools.iter().map(NvmeThinPool::lvm_path).collect();
    let mut args = vec![
        "--noheadings",
        "--nosuffix",
        "--units",
        "b",
        "--separator",
        ",",
        "-o",
        "vg_name,lv_name,lv_attr,lv_size,data_percent",
    ];
    args.extend(paths.iter().map(String::as_str));
    let stdout = checked(runner, "lvs", &args)?;
    let mut free: Vec<Option<u64>> = vec![None; pools.len()];
    for line in stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let fields: Vec<_> = line.split(',').map(str::trim).collect();
        let [vg, lv, attr, size, percent] = fields[..] else {
            return Err(MALFORMED);
        };
        let index = pools
            .iter()
            .position(|pool| pool.vg == vg && pool.thin_pool == lv)
            .ok_or(MALFORMED)?;
        // The first lv_attr character is the volume type; `t` is a thin pool.
        if !attr.starts_with('t') || free[index].is_some() {
            return Err(MALFORMED);
        }
        free[index] = Some(free_from_report(size, percent).ok_or(MALFORMED)?);
    }
    pools
        .iter()
        .zip(free)
        .map(|(pool, free)| free.map(|free| (pool.clone(), free)).ok_or(MALFORMED))
        .collect()
}

/// `lv_size * (100 - data_percent) / 100` in exact integer arithmetic, with the
/// percentage read as fixed-point hundredths.
fn free_from_report(size: &str, percent: &str) -> Option<u64> {
    let size = digits(size)?;
    let (whole, fraction) = percent.split_once('.').unwrap_or((percent, ""));
    if fraction.len() > 2 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hundredths = digits(whole)?
        .checked_mul(100)?
        .checked_add(format!("{fraction:0<2}").parse::<u64>().ok()?)?;
    if hundredths > 10_000 {
        return None;
    }
    u64::try_from(u128::from(size) * u128::from(10_000 - hundredths) / 10_000).ok()
}

fn digits(value: &str) -> Option<u64> {
    if value.is_empty() || value.len() > 20 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::free_from_report;

    #[test]
    fn free_space_uses_exact_fixed_point_percentages() {
        for (size, percent, free) in [
            ("1000", "0.00", Some(1000)),
            ("1000", "25.5", Some(745)),
            ("1000", "100.00", Some(0)),
            ("10000", "12.34", Some(8766)),
            ("3", "33", Some(2)),
            (
                "18446744073709551615",
                "0.01",
                Some(18_444_899_399_302_180_659),
            ),
            ("1000", "100.01", None),
            ("1000", "-1.00", None),
            ("1000", "1.234", None),
            ("1000", "", None),
            ("1000", ".5", None),
            ("1000", "NaN", None),
            ("-1000", "1.00", None),
            ("+1000", "1.00", None),
            ("1.5", "1.00", None),
            ("18446744073709551616", "0.00", None),
        ] {
            assert_eq!(free_from_report(size, percent), free, "{size} {percent}");
        }
    }
}
