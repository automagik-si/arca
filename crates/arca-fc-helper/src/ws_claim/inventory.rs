//! The host's krbd mappings. Skeleton: [`inventory`] lists nothing and reads nothing, until its tests come.

use super::WsHost;

/// One krbd mapping as the kernel lists it. Its option string is kept only as the map tokens it carries (it may hold a
/// key) and is never printed.
pub struct Mapping {
    pub id: u32,
    pub pool: String,
    pub namespace: String,
    pub image: String,
    pub image_id: String,
    pub snap: String,
    pub diskseq: u64,
    pub ro: bool,
    tokens: Vec<String>,
}

impl std::fmt::Debug for Mapping {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mapping")
            .field("id", &self.id)
            .field("pool", &self.pool)
            .field("namespace", &self.namespace)
            .field("image", &self.image)
            .field("image_id", &self.image_id)
            .field("snap", &self.snap)
            .field("diskseq", &self.diskseq)
            .field("ro", &self.ro)
            .field("tokens", &self.tokens.len())
            .finish()
    }
}

impl Mapping {
    pub fn holds(&self, _token: &str) -> bool {
        false
    }

    pub fn of_workspace(&self, _svc: &str, _image_id: Option<&str>) -> bool {
        false
    }
}

pub fn inventory(_host: &WsHost<'_>) -> Result<Vec<Mapping>, String> {
    Ok(Vec::new())
}
