//! Demand-first post-copy pager. The backend owns the descriptor for its lifetime.
#![forbid(unsafe_code)]

use std::{
    collections::{BTreeMap, VecDeque},
    future::Future,
    io,
    time::Instant,
};

use serde::{Deserialize, Serialize};
use tokio::sync::watch;

pub const MIN_PAGE_BYTES: u64 = 4096;
pub const MAX_PAGE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_MEMORY_BYTES: u64 = 64 * 1024 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct GuestRegionUffdMapping {
    pub base_host_virt_addr: u64,
    pub size: u64,
    pub offset: u64,
    pub page_size_kib: u64,
}

impl GuestRegionUffdMapping {
    fn page_bytes(&self) -> Option<u64> {
        let size = self.page_size_kib.checked_mul(1024)?;
        (size.is_power_of_two() && (MIN_PAGE_BYTES..=MAX_PAGE_BYTES).contains(&size))
            .then_some(size)
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct PageFaultEvent {
    pub addr: u64,
    pub flags: u64,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Page {
    pub region_idx: usize,
    pub file_offset: u64,
    pub aligned_vaddr: u64,
    pub len: u64,
    index: usize,
}

struct Region {
    start: u64,
    end: u64,
    offset: u64,
    page_size: u64,
    first_page: usize,
}

pub struct RegionMap {
    regions: Vec<Region>,
    pages: usize,
    bytes: u64,
}

impl RegionMap {
    pub fn new(mut mappings: Vec<GuestRegionUffdMapping>, max_bytes: u64) -> io::Result<Self> {
        if mappings.is_empty() {
            return Err(invalid("empty guest memory mapping"));
        }
        mappings.sort_unstable_by_key(|m| m.base_host_virt_addr);
        let mut regions = Vec::with_capacity(mappings.len());
        let mut offsets = Vec::with_capacity(mappings.len());
        let (mut bytes, mut pages, mut last_end) = (0u64, 0usize, 0);
        for map in mappings {
            let start = map.base_host_virt_addr;
            let page_size = map
                .page_bytes()
                .ok_or_else(|| invalid("invalid guest page size"))?;
            let end = start
                .checked_add(map.size)
                .ok_or_else(|| invalid("guest address overflow"))?;
            let end_offset = map
                .offset
                .checked_add(map.size)
                .ok_or_else(|| invalid("guest offset overflow"))?;
            bytes = bytes
                .checked_add(map.size)
                .ok_or_else(|| invalid("guest size overflow"))?;
            if start < last_end
                || map.size == 0
                || [start, map.size, map.offset]
                    .into_iter()
                    .any(|n| !n.is_multiple_of(page_size))
                || bytes > max_bytes.min(MAX_MEMORY_BYTES)
                || end_offset > max_bytes.min(MAX_MEMORY_BYTES)
            {
                return Err(invalid("unaligned, overlapping or oversized guest memory"));
            }
            regions.push(Region {
                start,
                end,
                offset: map.offset,
                page_size,
                first_page: pages,
            });
            pages += (map.size / page_size) as usize;
            offsets.push((map.offset, end_offset));
            last_end = end;
        }
        offsets.sort_unstable();
        let mut expected = 0;
        for (start, end) in offsets {
            if start != expected {
                return Err(invalid("guest memory offsets are not contiguous"));
            }
            expected = end;
        }
        Ok(Self {
            regions,
            pages,
            bytes,
        })
    }

    pub fn memory_bytes(&self) -> u64 {
        self.bytes
    }

    pub fn page_at(&self, addr: u64) -> Option<Page> {
        let region_idx = self
            .regions
            .partition_point(|r| r.start <= addr)
            .checked_sub(1)?;
        let region = &self.regions[region_idx];
        (addr < region.end).then(|| {
            let offset = (addr - region.start) / region.page_size * region.page_size;
            self.page(region_idx, offset)
        })
    }

    fn page(&self, region_idx: usize, offset: u64) -> Page {
        let region = &self.regions[region_idx];
        Page {
            region_idx,
            file_offset: region.offset + offset,
            aligned_vaddr: region.start + offset,
            len: region.page_size,
            index: region.first_page + (offset / region.page_size) as usize,
        }
    }

    fn page_by_index(&self, index: usize) -> Page {
        let id = self.regions.partition_point(|r| r.first_page <= index) - 1;
        let region = &self.regions[id];
        self.page(id, (index - region.first_page) as u64 * region.page_size)
    }
}

pub trait UffdBackend: Send {
    fn poll_fault(&mut self) -> io::Result<Option<PageFaultEvent>>;
    fn copy(&mut self, page: Page, bytes: &[u8]) -> io::Result<()>;
    fn zero(&mut self, page: Page) -> io::Result<()>;
    fn wake(&mut self, page: Page) -> io::Result<()>;
}

pub trait PageFetcher: Send {
    /// Supplies the newest full page. The flag records a network fetch.
    fn fetch(&mut self, page: Page) -> impl Future<Output = io::Result<(Vec<u8>, bool)>> + Send;
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UffdStats {
    pub demand_faults: u64,
    pub background_pages: u64,
    pub zero_pages: u64,
    pub remote_fetches: u64,
    pub max_fault_latency_us: u64,
    pub resolved_pages: u64,
}

const WORD_BITS: usize = u64::BITS as usize;

pub struct UffdPager<B> {
    backend: B,
    map: RegionMap,
    resolved: Vec<u64>,
    stats: UffdStats,
}

impl<B: UffdBackend> UffdPager<B> {
    pub fn new(backend: B, map: RegionMap) -> Self {
        Self {
            backend,
            resolved: vec![0; map.pages.div_ceil(WORD_BITS)],
            map,
            stats: UffdStats::default(),
        }
    }

    fn is_resolved(&self, index: usize) -> bool {
        self.resolved[index / WORD_BITS] & (1 << (index % WORD_BITS)) != 0
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub async fn run(
        &mut self,
        fetcher: &mut impl PageFetcher,
        mut shutdown: watch::Receiver<bool>,
    ) -> io::Result<UffdStats> {
        if *shutdown.borrow() {
            return Ok(self.stats);
        }
        tokio::select! {
            biased;
            _ = shutdown.wait_for(|stop| *stop) => Ok(self.stats),
            result = self.feed(fetcher) => result,
        }
    }

    /// The stream owner handles any error by stopping the target before dropping this pager.
    pub async fn feed(&mut self, fetcher: &mut impl PageFetcher) -> io::Result<UffdStats> {
        self.feed_when(fetcher, || true).await
    }

    /// Resolves faults immediately and prefetches when `background_ready` allows it.
    /// The stream owner handles a failure as in [`Self::feed`].
    pub async fn feed_when(
        &mut self,
        fetcher: &mut impl PageFetcher,
        background_ready: impl Fn() -> bool + Send,
    ) -> io::Result<UffdStats> {
        let mut next = 0;
        while self.stats.resolved_pages < self.map.pages as u64 {
            let started = Instant::now();
            let fault = self.backend.poll_fault()?;
            let page = if let Some(event) = fault {
                let page = self
                    .map
                    .page_at(event.addr)
                    .ok_or_else(|| invalid("fault outside guest memory"))?;
                if self.is_resolved(page.index) {
                    self.backend.wake(page)?;
                    continue;
                }
                page
            } else {
                if !background_ready() {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                    continue;
                }
                while self.is_resolved(next) {
                    next += 1;
                }
                self.map.page_by_index(next)
            };
            let (bytes, remote) = fetcher.fetch(page).await?;
            if bytes.len() as u64 != page.len {
                return Err(invalid("fetched guest page has incorrect length"));
            }
            if bytes.iter().all(|&b| b == 0) {
                self.backend.zero(page)?;
                self.stats.zero_pages += 1;
            } else {
                self.backend.copy(page, &bytes)?;
            }
            self.resolved[page.index / WORD_BITS] |= 1 << (page.index % WORD_BITS);
            self.stats.resolved_pages += 1;
            self.stats.remote_fetches += u64::from(remote);
            if fault.is_some() {
                self.stats.demand_faults += 1;
                self.stats.max_fault_latency_us = self
                    .stats
                    .max_fault_latency_us
                    .max(u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
            } else {
                self.stats.background_pages += 1;
            }
            tokio::task::yield_now().await;
        }
        Ok(self.stats)
    }
}

#[derive(Default)]
pub struct FakeUffdBackend {
    pub faults: VecDeque<PageFaultEvent>,
    pub pages: BTreeMap<u64, Vec<u8>>,
    pub resolution_order: Vec<u64>,
}

impl UffdBackend for FakeUffdBackend {
    fn poll_fault(&mut self) -> io::Result<Option<PageFaultEvent>> {
        Ok(self.faults.pop_front())
    }
    fn copy(&mut self, page: Page, bytes: &[u8]) -> io::Result<()> {
        if self.pages.contains_key(&page.aligned_vaddr) {
            return Err(invalid("duplicate page resolution"));
        }
        self.pages.insert(page.aligned_vaddr, bytes.to_vec());
        self.resolution_order.push(page.aligned_vaddr);
        Ok(())
    }
    fn zero(&mut self, page: Page) -> io::Result<()> {
        self.copy(page, &vec![0; page.len as usize])
    }
    fn wake(&mut self, _: Page) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub struct LinuxUffdBackend(std::os::fd::OwnedFd);

#[cfg(target_os = "linux")]
impl LinuxUffdBackend {
    pub async fn accept(
        listener: &tokio::net::UnixListener,
    ) -> io::Result<(Self, Vec<GuestRegionUffdMapping>)> {
        let (socket, _) = listener.accept().await?;
        let (mappings, fd) = crate::uffd_sys::receive(socket).await?;
        Ok((Self(fd), mappings))
    }

    /// Negotiate a caller-owned, freshly opened descriptor before registering ranges.
    /// Firecracker handshakes supply an already negotiated descriptor.
    pub fn negotiate_new_fd(fd: std::os::fd::BorrowedFd<'_>) -> io::Result<()> {
        crate::uffd_sys::uffd_api(fd)
    }
}

#[cfg(target_os = "linux")]
impl UffdBackend for LinuxUffdBackend {
    fn poll_fault(&mut self) -> io::Result<Option<PageFaultEvent>> {
        use std::os::fd::AsFd;
        crate::uffd_sys::uffd_read_event(self.0.as_fd())
    }

    fn copy(&mut self, page: Page, bytes: &[u8]) -> io::Result<()> {
        use std::os::fd::AsFd;
        crate::uffd_sys::uffd_copy(self.0.as_fd(), page.aligned_vaddr, bytes, page.len)
    }

    fn zero(&mut self, page: Page) -> io::Result<()> {
        use std::os::fd::AsFd;
        match crate::uffd_sys::uffd_zeropage(self.0.as_fd(), page.aligned_vaddr, page.len) {
            Err(e) if matches!(e.raw_os_error(), Some(libc::EINVAL | libc::EOPNOTSUPP)) => {
                // Some backing mappings (hugetlb in particular) only support COPY.
                self.copy(page, &vec![0; page.len as usize])
            }
            result => result,
        }
    }

    fn wake(&mut self, page: Page) -> io::Result<()> {
        use std::os::fd::AsFd;
        crate::uffd_sys::uffd_wake(self.0.as_fd(), page.aligned_vaddr, page.len)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn region_map_checks_geometry_and_aligns_fault_addresses() {
        let a = GuestRegionUffdMapping {
            base_host_virt_addr: 0x8000,
            size: 8192,
            offset: 0,
            page_size_kib: 4,
        };
        let b = GuestRegionUffdMapping {
            base_host_virt_addr: 0x20000,
            size: 4096,
            offset: 8192,
            page_size_kib: 4,
        };
        let map = RegionMap::new(vec![b.clone(), a.clone()], 12288).unwrap();
        let page = map.page_at(0x200ff).unwrap();
        assert_eq!(
            (page.region_idx, page.file_offset, page.aligned_vaddr),
            (1, 8192, 0x20000)
        );
        assert!(map.page_at(0x10000).is_none());
        assert!(RegionMap::new(vec![a.clone(), b], 8192).is_err());
        assert!(RegionMap::new(Vec::new(), 8192).is_err());

        for bad in [
            GuestRegionUffdMapping {
                base_host_virt_addr: 0x9000,
                offset: 8192,
                ..a.clone()
            },
            GuestRegionUffdMapping {
                base_host_virt_addr: 0x20000,
                offset: 4096,
                ..a.clone()
            },
            GuestRegionUffdMapping {
                base_host_virt_addr: u64::MAX - 4095,
                ..a.clone()
            },
            GuestRegionUffdMapping {
                base_host_virt_addr: 0x20000,
                offset: u64::MAX - 4095,
                ..a.clone()
            },
            GuestRegionUffdMapping {
                base_host_virt_addr: 0x20001,
                ..a.clone()
            },
            GuestRegionUffdMapping {
                page_size_kib: 6,
                ..a.clone()
            },
            GuestRegionUffdMapping {
                size: 0,
                ..a.clone()
            },
        ] {
            assert!(RegionMap::new(vec![a.clone(), bad], MAX_MEMORY_BYTES).is_err());
        }
    }
}
