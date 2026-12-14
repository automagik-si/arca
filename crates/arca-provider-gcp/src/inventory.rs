//! v1 has no arbitrary metadata or credential fields. Project selected facts
//! into revisions and dependency edges. Source names (including SQL users)
//! are opaque, stable, location-qualified identifiers.
use crate::{
    Result,
    gcp::{Collection::*, Export, Http},
    id, now_ms,
};
use arca_provider::wire::*;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const BAD: Failure = Failure::Incomplete;
type Nodes = BTreeMap<ResourceKey, Observation>;

fn text<'a>(row: &'a Value, key: &str) -> Result<&'a str> {
    row[key].as_str().filter(|s| !s.is_empty()).ok_or(BAD)
}

fn last(path: &str) -> Result<&str> {
    path.rsplit('/').next().filter(|s| !s.is_empty()).ok_or(BAD)
}

fn label(name: &str) -> Result<&str> {
    if name.is_empty()
        || name.len() > 128
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(BAD);
    }
    Ok(name)
}

fn array<'a>(row: &'a Value, key: &str) -> Result<&'a [Value]> {
    match row.get(key) {
        None => Ok(&[]),
        Some(Value::Array(values)) => Ok(values),
        _ => Err(BAD),
    }
}

fn count(value: &Value) -> Result<u64> {
    if let Some(n) = value.as_u64() {
        return Ok(n);
    }
    let s = value.as_str().ok_or(BAD)?;
    s.parse().map_err(|_| BAD)
}

fn digest(value: &Value) -> Digest {
    Digest::of(value.to_string().as_bytes())
}

struct Graph<'a> {
    scope: &'a Scope,
    time: u64,
    nodes: Nodes,
}

impl Graph<'_> {
    fn key(&self, kind: &str, location: &str, name: &str) -> Result<ResourceKey> {
        Ok(ResourceKey {
            scope: self.scope.clone(),
            kind: id(kind)?,
            region: id(location)?,
            external_id: id(&Digest::of(name.as_bytes()).to_hex())?,
        })
    }

    fn insert(&mut self, key: ResourceKey, facts: Value, mut deps: Vec<ResourceKey>) -> Result<()> {
        deps.sort();
        deps.dedup();
        let revision = digest(&json!([facts, deps]));
        let obs = Observation {
            key: key.clone(),
            revision,
            observed_ms: self.time,
            ownership: Field::Unknown(Reason::Unverified),
            cost_micros: Field::Unknown(Reason::Missing),
            dependencies: deps,
        };
        if self.nodes.len() >= 32_768 || self.nodes.insert(key, obs).is_some() {
            return Err(BAD);
        }
        Ok(())
    }

    fn tags(&mut self, tags: &[Value]) -> Result<Vec<ResourceKey>> {
        let mut keys = Vec::new();
        for tag in tags {
            let key = self.key("network-tag", "global", tag.as_str().ok_or(BAD)?)?;
            if !self.nodes.contains_key(&key) {
                self.insert(key.clone(), tag.clone(), vec![])?;
            }
            keys.push(key);
        }
        Ok(keys)
    }

    fn compute(&mut self, facet: &str, row: Value) -> Result<()> {
        let name = text(&row, "name")?;
        let mut deps = Vec::new();
        let (kind, loc, facts) = match facet {
            "instances" => {
                let zone = last(text(&row, "zone")?)?;
                let nested = row["advancedMachineFeatures"]
                    .get("enableNestedVirtualization")
                    .map_or(Ok(false), |v| v.as_bool().ok_or(BAD))?;
                deps.extend(self.tags(array(&row["tags"], "items")?)?);
                for disk in row["disks"].as_array().ok_or(BAD)? {
                    if disk["type"] == "SCRATCH" {
                        continue;
                    }
                    let source = text(disk, "source")?;
                    let parts: Vec<_> = source.split('/').collect();
                    let [
                        ..,
                        "projects",
                        project,
                        "zones" | "regions",
                        location,
                        "disks",
                        disk,
                    ] = parts.as_slice()
                    else {
                        return Err(BAD);
                    };
                    if *project != self.scope.provider_account.as_str() {
                        return Err(BAD);
                    }
                    deps.push(self.key("disk", label(location)?, label(disk)?)?);
                }
                for gpu in array(&row, "guestAccelerators")? {
                    count(&gpu["acceleratorCount"])?;
                    deps.push(self.key(
                        "accelerator",
                        zone,
                        last(text(gpu, "acceleratorType")?)?,
                    )?);
                }
                let nics = row["networkInterfaces"].as_array().ok_or(BAD)?;
                (
                    if nested { "gce-nested" } else { "gce" },
                    zone,
                    json!({
                        "machine":last(text(&row,"machineType")?)?, "status":text(&row,"status")?,
                        "nics":nics,"disks":row["disks"],"gpus":row["guestAccelerators"],"nested":nested
                    }),
                )
            }
            "disks" => {
                let location = last(text(&row, "zone").or_else(|_| text(&row, "region"))?)?;
                (
                    "disk",
                    location,
                    json!({"type":last(text(&row,"type")?)?,
                    "gib":count(&row["sizeGb"])?, "users":array(&row,"users")?,
                    "encryption":row["diskEncryptionKey"],"replicas":row["replicaZones"]}),
                )
            }
            "firewalls" => {
                for tags in ["targetTags", "sourceTags"] {
                    deps.extend(self.tags(array(&row, tags)?)?);
                }
                (
                    "firewall",
                    "global",
                    json!({"network":text(&row,"network")?,"direction":row["direction"],
                    "priority":row["priority"],"source":row["sourceRanges"],"destination":row["destinationRanges"],
                    "allowed":row["allowed"],"denied":row["denied"],"disabled":row["disabled"],
                    "targetTags":row["targetTags"],"sourceTags":row["sourceTags"]}),
                )
            }
            "acceleratorTypes" => (
                "accelerator",
                last(text(&row, "zone")?)?,
                json!({"type":name,"max":count(&row["maximumCardsPerInstance"])?}),
            ),
            "reservations" => {
                let zone = last(text(&row, "zone")?)?;
                let specific = &row["specificReservation"];
                for gpu in array(&specific["instanceProperties"], "guestAccelerators")? {
                    count(&gpu["acceleratorCount"])?;
                    deps.push(self.key(
                        "accelerator",
                        zone,
                        last(text(gpu, "acceleratorType")?)?,
                    )?);
                }
                (
                    "reservation",
                    zone,
                    json!({"status":text(&row,"status")?,
                    "count":count(&specific["count"])?, "used":specific["inUseCount"],
                    "properties":specific["instanceProperties"]}),
                )
            }
            _ => return Err(BAD),
        };
        let key = self.key(kind, label(loc)?, name)?;
        self.insert(key, facts, deps)
    }

    async fn load_sql(&mut self, api: &mut Export<'_>) -> Result<()> {
        let project = self.scope.provider_account.as_str();
        let base = format!("sql/v1beta4/projects/{project}/instances");
        for row in api
            .list("sqladmin", &base, Sql("sql#instancesList"))
            .await?
        {
            self.sql(api, &base, &row).await?;
        }
        Ok(())
    }

    async fn sql(&mut self, api: &mut Export<'_>, base: &str, row: &Value) -> Result<()> {
        let name = label(text(row, "name")?)?;
        let region = label(text(row, "region")?)?;
        let dbs = api
            .list(
                "sqladmin",
                &format!("{base}/{name}/databases"),
                Sql("sql#databasesList"),
            )
            .await?;
        let users = api
            .list(
                "sqladmin",
                &format!("{base}/{name}/users"),
                Sql("sql#usersList"),
            )
            .await?;
        let shared = dbs.len() > 1 || users.len() > 1;
        let key = self.key(
            if shared {
                "cloud-sql-shared"
            } else {
                "cloud-sql"
            },
            region,
            name,
        )?;
        self.insert(
            key.clone(),
            json!({"engine":text(row,"databaseVersion")?,
            "ha":row["settings"]["availabilityType"] == "REGIONAL","shared":shared}),
            vec![],
        )?;
        for (kind, items) in [("sql-database", dbs), ("sql-user", users)] {
            for item in items {
                let identity = json!([name, text(&item, "name")?, item["host"]]).to_string();
                let child = self.key(kind, region, &identity)?;
                self.insert(
                    child,
                    json!([item["type"], item["charset"], item["collation"]]),
                    vec![key.clone()],
                )?;
            }
        }
        Ok(())
    }

    async fn run(
        &mut self,
        api: &mut Export<'_>,
        target: Option<&ResourceKey>,
        row: &Value,
    ) -> Result<()> {
        let parts: Vec<_> = text(row, "name")?.split('/').collect();
        let ["projects", project, "locations", region, "services", name] = parts.as_slice() else {
            return Err(BAD);
        };
        // Run can canonicalize the project ID to its numeric project number.
        let numbered =
            (1..=32).contains(&project.len()) && project.bytes().all(|b| b.is_ascii_digit());
        if *project != self.scope.provider_account.as_str() && !numbered {
            return Err(BAD);
        }
        let region = label(region)?;
        let name = label(name)?;
        if target.is_some_and(|key| key.region.as_str() != region) {
            return Err(BAD);
        }
        let template = &row["template"];
        let limits: Vec<_> = template["containers"]
            .as_array()
            .ok_or(BAD)?
            .iter()
            .map(|container| &container["resources"]["limits"])
            .collect();
        if limits.is_empty() {
            return Err(BAD);
        }
        let key = self.key("cloud-run", region, name)?;
        let volumes = array(template, "volumes")?;
        // Discovery already loaded SQL. A regional sibling must still validate,
        // but only the requested service can require SQL classification.
        if target == Some(&key) && volumes.iter().any(|v| v.get("cloudSqlInstance").is_some()) {
            self.load_sql(api).await?;
        }
        let mut deps = Vec::new();
        for volume in volumes {
            for sql in array(&volume["cloudSqlInstance"], "instances")? {
                let parts: Vec<_> = sql.as_str().ok_or(BAD)?.split(':').collect();
                let [project, loc, db] = parts.as_slice() else {
                    return Err(BAD);
                };
                if *project != self.scope.provider_account.as_str() {
                    return Err(BAD);
                }
                let loc = label(loc)?;
                let db = label(db)?;
                let shared = self.key("cloud-sql-shared", loc, db)?;
                deps.push(if self.nodes.contains_key(&shared) {
                    shared
                } else {
                    self.key("cloud-sql", loc, db)?
                });
            }
        }
        self.insert(
            key,
            json!({
                "scaling":row["scaling"],"min":template["scaling"]["minInstanceCount"],
                "max":template["scaling"]["maxInstanceCount"], "limits":limits,
                "gpu":template["nodeSelector"]["accelerator"],"ingress":row["ingress"]
            }),
            deps,
        )
    }
}

// Targeted observation reads only the collections needed to reproduce that
// node. Discovery and service graphs require a closed set of dependencies.
pub async fn scan(
    http: &Http,
    scope: &Scope,
    token: &str,
    target: Option<&ResourceKey>,
) -> Result<Snapshot> {
    let mut api = Export::new(http, token, target.is_none());
    let mut graph = Graph {
        scope,
        time: now_ms()?,
        nodes: Nodes::new(),
    };
    let project = scope.provider_account.as_str();
    let compute = format!("compute/v1/projects/{project}");
    let needs = |kinds: &[&str]| target.is_none_or(|k| kinds.contains(&k.kind.as_str()));
    for (facet, kinds) in [
        ("instances", &["gce", "gce-nested", "network-tag"][..]),
        ("disks", &["disk"]),
        ("acceleratorTypes", &["accelerator"]),
        ("reservations", &["reservation"]),
        ("firewalls", &["firewall", "network-tag"]),
    ] {
        if !needs(kinds) {
            continue;
        }
        let (level, collection) = if facet == "firewalls" {
            ("global", Firewalls)
        } else {
            ("aggregated", Required(facet))
        };
        let path = format!("{compute}/{level}/{facet}");
        for row in api.list("compute", &path, collection).await? {
            graph.compute(facet, row)?;
        }
    }
    if needs(&["bucket"]) {
        let path = format!("storage/v1/b?project={project}");
        for bucket in api.list("storage", &path, Buckets).await? {
            let location = text(&bucket, "location")?.to_ascii_lowercase();
            let key = graph.key("bucket", &location, text(&bucket, "name")?)?;
            let facts = json!({
                "class":text(&bucket,"storageClass")?,
                "versioning":bucket["versioning"]["enabled"],
                "residency":bucket["customPlacementConfig"]
            });
            graph.insert(key, facts, vec![])?;
        }
    }
    if needs(&["cloud-sql", "cloud-sql-shared", "sql-database", "sql-user"]) {
        graph.load_sql(&mut api).await?;
    }
    if needs(&["quota"]) {
        for row in api
            .list("compute", &format!("{compute}/regions"), Required("items"))
            .await?
        {
            let region = label(text(&row, "name")?)?;
            for quota in row["quotas"].as_array().ok_or(BAD)? {
                let key = graph.key("quota", region, text(quota, "metric")?)?;
                if !quota["limit"].is_number() || !quota["usage"].is_number() {
                    return Err(BAD);
                }
                graph.insert(
                    key,
                    json!([quota["metric"], quota["limit"], quota["usage"]]),
                    vec![],
                )?;
            }
        }
    }
    if needs(&["cloud-run"]) {
        let region = target.map(|key| label(key.region.as_str())).transpose()?;
        let path = format!(
            "v2/projects/{project}/locations/{}/services",
            region.unwrap_or("-")
        );
        for service in api.list("run", &path, Services).await? {
            graph.run(&mut api, target, &service).await?;
        }
    }
    let nodes = graph.nodes;
    if target.is_none()
        && nodes
            .values()
            .flat_map(|obs| &obs.dependencies)
            .any(|key| !nodes.contains_key(key))
    {
        return Err(BAD);
    }
    let revisions: Vec<_> = nodes.values().map(|o| (&o.key, &o.revision)).collect();
    let digest = digest(&json!(revisions));
    Ok(Snapshot { digest, nodes })
}

pub struct Snapshot {
    pub digest: Digest,
    nodes: Nodes,
}

impl Snapshot {
    pub fn observe(&self, key: &ResourceKey) -> Result<&Observation> {
        self.nodes.get(key).ok_or(BAD)
    }

    pub fn page(&self, query: PageQuery) -> Result<Page> {
        let snapshot = id(&self.digest.to_hex())?;
        let offset = match (query.snapshot, query.cursor) {
            (None, None) => 0,
            (Some(s), Some(c)) if s == snapshot => c
                .as_str()
                .parse::<usize>()
                .ok()
                .filter(|i| *i > 0 && *i < self.nodes.len() && i.is_multiple_of(128))
                .ok_or(BAD)?,
            _ => return Err(BAD),
        };
        let resources: Vec<_> = self
            .nodes
            .values()
            .skip(offset)
            .take(128)
            .cloned()
            .collect();
        let end = offset.checked_add(resources.len()).ok_or(BAD)?;
        let next = (end < self.nodes.len())
            .then(|| id(&end.to_string()))
            .transpose()?;
        Ok(Page {
            snapshot,
            next,
            partial: false,
            resources,
        })
    }

    pub fn graph(&self, root: ResourceKey) -> Result<ServiceGraph> {
        self.observe(&root)?;
        let mut edges: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for obs in self.nodes.values() {
            for dep in &obs.dependencies {
                edges.entry(dep).or_default().push(&obs.key);
                edges.entry(&obs.key).or_default().push(dep);
            }
        }
        let mut pending = vec![&root];
        let mut seen = BTreeSet::new();
        while let Some(key) = pending.pop() {
            if seen.insert(key)
                && let Some(neighbors) = edges.get(key)
            {
                pending.extend(neighbors.iter().copied());
            }
        }
        let resources = seen
            .into_iter()
            .map(|k| self.observe(k).cloned())
            .collect::<Result<_>>()?;
        Ok(ServiceGraph { root, resources })
    }
}
