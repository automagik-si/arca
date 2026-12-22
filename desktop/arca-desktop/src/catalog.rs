//! The apps the launcher can open: what a node's `service_list` and `route_list` answer, and the apps a person names in
//! the config. An app is known by its identity, `<node>/<service>`, never by its address or its title, so a window found
//! for it is the same window whatever the address turns out to be.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// An app's identity: the node's label and the service's name, `hx470/alex`. A configured app gives its own.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AppId(pub String);

impl AppId {
    pub fn on_node(node: &str, service: &str) -> AppId {
        AppId(format!("{node}/{service}"))
    }
}

impl fmt::Display for AppId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One app the launcher lists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct App {
    pub id: AppId,
    /// What the launcher shows and the window's title.
    pub title: String,
    /// The template it was made from, empty for a configured app. Searched as well as the title.
    pub template: String,
    /// The web UI it opens, or None when nothing the node answers names one: such an app is listed and not openable.
    pub url: Option<String>,
    /// The service's state as the node reported it, empty for a configured app.
    pub state: String,
}

/// How the addresses of one node's services are made when no route names them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NodeView {
    /// The node's label in an app's identity.
    pub label: String,
    /// The tailnet's name, `example` for `example.ts.net`: a published dash is at `https://<node>.<tailnet>.ts.net:8443/`.
    #[serde(default)]
    pub tailnet: Option<String>,
    /// The host a service's lan proxy port is reached at: `http://<lanHost>:<lanPort>/`.
    #[serde(default)]
    pub lan_host: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct CatalogError(pub String);

impl fmt::Display for CatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The JSON a call printed may be the tool's structured content itself or a reply that carries it.
fn structured(v: &Value) -> &Value {
    if let Some(inner) = v.get("structuredContent") {
        return inner;
    }
    if let Some(inner) = v.get("result").and_then(|r| r.get("structuredContent")) {
        return inner;
    }
    v
}

/// A name the launcher shows for a known template, so "Alex" finds the Alex app whatever its service is called.
pub fn template_title(template: &str) -> Option<&'static str> {
    match template {
        "alex" => Some("Alex"),
        "automagik" | "automagik-server" | "automagik-workspace" => Some("Automagik"),
        "omni-api" => Some("Omni"),
        "workit" => Some("Workit"),
        "gitlab" => Some("GitLab"),
        _ => None,
    }
}

/// An address the launcher opens: http or https, a host, no user name or password, nothing that is not printable.
pub fn safe_url(url: &str) -> Option<String> {
    if url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return None;
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    Some(url.to_string())
}

/// The Incus project Arca's services live in (arca-api `limits::SERVICE_PROJECT`).
pub const SERVICE_PROJECT: &str = "arcak-svc";

/// A DNS label: letters, digits and inner hyphens, 1 to 63 of them. A published node's name is pasted into a host name,
/// so nothing else may reach it.
fn host_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// The order a route's reach is preferred in, for a desktop on the person's own network.
fn reach_rank(reach: &str) -> u8 {
    match reach {
        "tailnet" => 0,
        "lan" => 1,
        "public" => 2,
        "private" => 3,
        _ => 4,
    }
}

/// The apps of one node, from what its `service_list` and `route_list` answered, ordered by title.
pub fn from_node(
    view: &NodeView,
    services: &Value,
    routes: &Value,
) -> Result<Vec<App>, CatalogError> {
    if view.label.is_empty() || view.label.contains('/') {
        return Err(CatalogError(format!(
            "the node label {:?} must be a non-empty word without a slash",
            view.label
        )));
    }
    let services = structured(services)
        .get("services")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            CatalogError(format!(
                "{}: service_list answered no services array",
                view.label
            ))
        })?;
    let routes: &[Value] = structured(routes)
        .get("routes")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice);

    let mut apps = Vec::new();
    for service in services {
        let Some(name) = service
            .get("name")
            .and_then(Value::as_str)
            .filter(|n| !n.is_empty())
        else {
            continue;
        };
        let template = service
            .get("template")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let state = service
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let url = service_url(view, name, service, routes);
        let title = match template_title(&template) {
            Some(known) if known.eq_ignore_ascii_case(name) => known.to_string(),
            Some(known) => format!("{known} ({name})"),
            None => name.to_string(),
        };
        apps.push(App {
            id: AppId::on_node(&view.label, name),
            title,
            template,
            url,
            state,
        });
    }
    apps.sort_by(|a, b| {
        a.title
            .to_lowercase()
            .cmp(&b.title.to_lowercase())
            .then(a.id.cmp(&b.id))
    });
    Ok(apps)
}

/// A service's web UI: a route to it first, then its published dash on the tailnet, then its lan proxy port. None when
/// none of them is known; the launcher never guesses an address and never puts a token in one.
fn service_url(view: &NodeView, name: &str, service: &Value, routes: &[Value]) -> Option<String> {
    let routed = routes
        .iter()
        .filter(|r| r.get("instance").and_then(Value::as_str) == Some(name))
        // The services service_list answers live in the node's service project; a route to an instance of the same name
        // in another project is not theirs.
        .filter(|r| {
            r.get("project")
                .and_then(Value::as_str)
                .is_none_or(|p| p == SERVICE_PROJECT)
        })
        .filter_map(|r| {
            let url = safe_url(r.get("url").and_then(Value::as_str)?)?;
            Some((
                reach_rank(r.get("reach").and_then(Value::as_str).unwrap_or("")),
                url,
            ))
        })
        .min();
    if let Some((_, url)) = routed {
        return Some(url);
    }
    let published = service.get("published").filter(|p| !p.is_null());
    if let (Some(published), Some(tailnet)) = (published, &view.tailnet)
        && let Some(node) = published.get("node").and_then(Value::as_str)
        && host_label(node)
        && tailnet.split('.').all(host_label)
    {
        let port = published
            .get("port")
            .and_then(Value::as_u64)
            .unwrap_or(8443);
        if let Some(url) = safe_url(&format!("https://{node}.{tailnet}.ts.net:{port}/")) {
            return Some(url);
        }
    }
    if let (Some(port), Some(host)) = (
        service.get("lanPort").and_then(Value::as_u64),
        &view.lan_host,
    ) {
        return safe_url(&format!("http://{host}:{port}/"));
    }
    None
}

/// An app a person names in the config, with its own identity and address.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfiguredApp {
    pub id: String,
    pub title: String,
    pub url: String,
}

impl ConfiguredApp {
    pub fn to_app(&self) -> Result<App, CatalogError> {
        if self.id.is_empty() || self.title.is_empty() {
            return Err(CatalogError(
                "a configured app needs an id and a title".into(),
            ));
        }
        let url = safe_url(&self.url).ok_or_else(|| {
            CatalogError(format!(
                "{}: the url must be http or https without a user name",
                self.id
            ))
        })?;
        Ok(App {
            id: AppId(self.id.clone()),
            title: self.title.clone(),
            template: String::new(),
            url: Some(url),
            state: String::new(),
        })
    }
}

/// Every app from every source, one per identity: the first source that names an identity keeps it.
pub fn merge(sources: Vec<Vec<App>>) -> Vec<App> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for app in sources.into_iter().flatten() {
        if seen.insert(app.id.clone()) {
            out.push(app);
        }
    }
    out
}
