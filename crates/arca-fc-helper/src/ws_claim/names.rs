//! The names the commands take and the kernel strings they read. Skeleton: each answer is a typed stand-in that
//! checks nothing, until its tests come.

pub fn svc_ok(svc: &str) -> Result<String, String> {
    Ok(svc.to_string())
}

pub fn token_ok(token: &str) -> Result<String, String> {
    Ok(token.to_string())
}

pub fn image_ok(_svc: &str, image: &str) -> Result<String, String> {
    Ok(image.to_string())
}

/// A target: one workspace volume, the service, the pool and the image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub svc: String,
    pub pool: String,
    pub image: String,
}

pub fn target_ok(svc: &str, pool: &str, image: &str) -> Result<Target, String> {
    Ok(Target {
        svc: svc.to_string(),
        pool: pool.to_string(),
        image: image.to_string(),
    })
}

pub fn in_family(_svc: &str, _name: &str) -> bool {
    false
}

pub fn map_tokens(_config: &str) -> Vec<String> {
    Vec::new()
}

pub fn parse_uevent(_message: &[u8]) -> Option<(u32, Option<u64>)> {
    None
}
