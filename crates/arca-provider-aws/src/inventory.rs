//! Project selected facts into opaque revisions. The v1 wire exposes only
//! resource kinds, dependency topology and scope-qualified opaque keys.
use crate::{
    Result,
    aws::{Ecs, Export, Http, Query},
    id, now_ms, opaque,
    sts::Credentials,
    xml::Element,
};
use arca_provider::wire::*;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const BAD: Failure = Failure::Incomplete;
type Nodes = BTreeMap<ResourceKey, Observation>;
type Subnets = BTreeMap<String, (String, String)>;

fn digest(v: &Value) -> Digest {
    Digest::of(v.to_string().as_bytes())
}
fn text<'a>(v: &'a Value, field: &str) -> Result<&'a str> {
    v[field].as_str().filter(|s| !s.is_empty()).ok_or(BAD)
}
fn label(s: &str) -> Result<&str> {
    if s.is_empty()
        || s.len() > 255
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err(BAD);
    }
    Ok(s)
}

struct Graph<'a> {
    scope: &'a Scope,
    region: &'a Id,
    time: u64,
    nodes: Nodes,
    subnets: Subnets,
}

impl Graph<'_> {
    fn key(&self, kind: &str, name: &str) -> Result<ResourceKey> {
        Ok(ResourceKey {
            scope: self.scope.clone(),
            region: self.region.clone(),
            kind: id(kind)?,
            external_id: id(&opaque::hash(name)?)?,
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
        if self.nodes.len() >= 8192 || self.nodes.insert(key, obs).is_some() {
            return Err(BAD);
        }
        Ok(())
    }
    fn owner(&self, row: &Element) -> Result<()> {
        for field in [
            "ownerId",
            "instanceOwnerId",
            "associatedResourceOwnerId",
            "accountId",
        ] {
            if row
                .maybe(field)?
                .is_some_and(|v| v != self.scope.provider_account.as_str())
            {
                return Err(BAD);
            }
        }
        if row
            .maybe("region")?
            .is_some_and(|v| v != self.region.as_str())
        {
            return Err(BAD);
        }
        Ok(())
    }
    fn arn<'a>(&self, arn: &'a str, service: &str, kind: &str) -> Result<&'a str> {
        let prefix = format!(
            "arn:aws:{service}:{}:{}:{kind}",
            self.region.as_str(),
            self.scope.provider_account.as_str()
        );
        arn.strip_prefix(&prefix)
            .filter(|s| !s.is_empty() && s.len() <= 512)
            .ok_or(BAD)
    }
    fn zone<'a>(&self, az: &'a str) -> Result<&'a str> {
        if !az.strip_prefix(self.region.as_str()).is_some_and(|suffix| {
            suffix.len() == 1 && suffix.bytes().all(|b| b.is_ascii_lowercase())
        }) {
            return Err(BAD);
        }
        Ok(az)
    }
    fn subnet(&self, name: &str, vpc: &str, az: Option<&str>) -> Result<ResourceKey> {
        let (network, zone) = self.subnets.get(name).ok_or(BAD)?;
        if vpc != network || az.is_some_and(|v| v != zone) {
            return Err(BAD);
        }
        self.key("subnet", name)
    }

    async fn network(&mut self, api: &mut Export<'_>) -> Result<()> {
        for row in api.list(Query::Subnets).await? {
            self.owner(&row)?;
            let name = label(row.text("subnetId")?)?;
            let vpc = label(row.text("vpcId")?)?;
            let az = self.zone(row.text("availabilityZone")?)?;
            if self
                .subnets
                .insert(name.into(), (vpc.into(), az.into()))
                .is_some()
            {
                return Err(BAD);
            }
        }
        let mut gateways = BTreeMap::new();
        for row in api.list(Query::Nat).await? {
            self.owner(&row)?;
            let name = label(row.text("natGatewayId")?)?;
            let state = row.text("state")?;
            if state == "deleted" {
                continue;
            }
            let vpc = label(row.text("vpcId")?)?;
            let subnet = row.text("subnetId")?;
            let dep = self.subnet(subnet, vpc, row.maybe("availabilityZone")?)?;
            let (_, az) = self.subnets.get(subnet).ok_or(BAD)?;
            gateways.insert(name.to_owned(), vpc.to_owned());
            self.insert(
                self.key("nat-gateway", name)?,
                json!([vpc, az, state]),
                vec![dep],
            )?;
        }
        let mut explicit = BTreeMap::new();
        let mut main = BTreeMap::new();
        for row in api.list(Query::Routes).await? {
            self.owner(&row)?;
            let key = self.key("route-table", label(row.text("routeTableId")?)?)?;
            let vpc = label(row.text("vpcId")?)?;
            for assoc in row.child("associationSet")?.rows("item")? {
                if let Some(subnet) = assoc.maybe("subnetId")? {
                    self.subnet(subnet, vpc, None)?;
                    if explicit.insert(subnet.to_owned(), key.clone()).is_some() {
                        return Err(BAD);
                    }
                } else if assoc.maybe("main")? == Some("true")
                    && main.insert(vpc.to_owned(), key.clone()).is_some()
                {
                    return Err(BAD);
                }
            }
            let mut routes = Vec::new();
            let mut deps = Vec::new();
            for route in row.child("routeSet")?.rows("item")? {
                let mut facts = BTreeMap::new();
                for field in &route.children {
                    facts.insert(&field.name, route.text(&field.name)?);
                }
                if let Some(nat) = route.maybe("natGatewayId")? {
                    match gateways.get(label(nat)?) {
                        Some(network) if network == vpc => deps.push(self.key("nat-gateway", nat)?),
                        // A deleted target can outlive its gateway in the route facts.
                        None if route.maybe("state")? == Some("blackhole") => {}
                        _ => return Err(BAD),
                    }
                }
                for (field, kind) in [
                    ("gatewayId", "internet-gateway"),
                    ("vpcPeeringConnectionId", "vpc-peering"),
                ] {
                    if let Some(target) = route.maybe(field)?
                        && target != "local"
                    {
                        let target = self.key(kind, label(target)?)?;
                        if !self.nodes.contains_key(&target) {
                            self.insert(target.clone(), json!(kind), vec![])?;
                        }
                        deps.push(target);
                    }
                }
                routes.push(facts);
            }
            routes.sort();
            self.insert(key, json!([vpc, routes]), deps)?;
        }
        for (name, (vpc, az)) in self.subnets.clone() {
            let deps = explicit
                .get(&name)
                .or_else(|| main.get(&vpc))
                .cloned()
                .into_iter()
                .collect();
            self.insert(self.key("subnet", &name)?, json!([vpc, az]), deps)?;
        }
        Ok(())
    }

    async fn compute(&mut self, api: &mut Export<'_>) -> Result<()> {
        // Both APIs must agree on the complete attachment set, including AZ.
        let mut attached = BTreeSet::new();
        for row in api.list(Query::Volumes).await? {
            self.owner(&row)?;
            let vol = label(row.text("volumeId")?)?;
            let az = self.zone(row.text("availabilityZone")?)?;
            let size = row.text("size")?.parse::<u64>().map_err(|_| BAD)?;
            let encrypted = row.text("encrypted")?.parse::<bool>().map_err(|_| BAD)?;
            for a in row.child("attachmentSet")?.rows("item")? {
                self.owner(a)?;
                let vm = label(a.text("instanceId")?)?;
                if a.maybe("volumeId")?.is_some_and(|v| v != vol)
                    || a.maybe("instanceArn")?
                        .map(|v| self.arn(v, "ec2", "instance/"))
                        .transpose()?
                        .is_some_and(|v| v != vm)
                    || !attached.insert((vm.to_string(), vol.to_string(), az.to_string()))
                {
                    return Err(BAD);
                }
            }
            self.insert(
                self.key("ebs", vol)?,
                json!([az, row.text("volumeType")?, size, encrypted]),
                vec![],
            )?;
        }
        for reservation in api.list(Query::Instances).await? {
            self.owner(&reservation)?;
            for row in reservation.child("instancesSet")?.rows("item")? {
                self.owner(row)?;
                let vm = label(row.text("instanceId")?)?;
                let state = row.child("instanceState")?.text("name")?;
                if state == "terminated" {
                    // Leave any reported volume attachments unmatched for the final check.
                    continue;
                }
                let az = self.zone(row.child("placement")?.text("availabilityZone")?)?;
                let mut deps =
                    vec![self.subnet(row.text("subnetId")?, row.text("vpcId")?, Some(az))?];
                for mapping in row.child("blockDeviceMapping")?.rows("item")? {
                    if let Some(ebs) = mapping.optional("ebs")? {
                        self.owner(ebs)?;
                        let vol = label(ebs.text("volumeId")?)?;
                        if !attached.remove(&(vm.to_owned(), vol.to_owned(), az.to_owned())) {
                            return Err(BAD);
                        }
                        deps.push(self.key("ebs", vol)?);
                    } else {
                        mapping.text("virtualName")?;
                    }
                }
                let machine = row.text("instanceType")?;
                let nested = row
                    .optional("cpuOptions")?
                    .map(|c| c.maybe("nestedVirtualization"))
                    .transpose()?
                    .flatten();
                let kind = if machine.contains(".metal") {
                    "ec2-metal"
                } else if matches!(nested, Some("enabled" | "true")) {
                    "ec2-nested"
                } else {
                    "ec2"
                };
                self.insert(
                    self.key(kind, vm)?,
                    json!([az, machine, nested, state]),
                    deps,
                )?;
            }
        }
        if !attached.is_empty() {
            return Err(BAD);
        }
        Ok(())
    }

    fn database(&mut self, row: &Element) -> Result<()> {
        let name = label(row.text("DBInstanceIdentifier")?)?;
        if self.arn(row.text("DBInstanceArn")?, "rds", "db:")? != name {
            return Err(BAD);
        }
        let group = row.child("DBSubnetGroup")?;
        let vpc = group.text("VpcId")?;
        let mut deps = Vec::new();
        for subnet in group.child("Subnets")?.rows("Subnet")? {
            deps.push(self.subnet(subnet.text("SubnetIdentifier")?, vpc, None)?);
        }
        let mut names = BTreeSet::new();
        if let Some(db) = row.maybe("DBName")? {
            names.insert(label(db)?);
        }
        // RDS reports the initial database only. Operators can inventory
        // additional logical databases using the arca:databases tag.
        if let Some(tags) = row.optional("TagList")? {
            for tag in tags.rows("Tag")? {
                if tag.text("Key")? == "arca:databases" {
                    for db in tag.text("Value")?.split(',') {
                        names.insert(label(db)?);
                    }
                }
            }
        }
        let key = self.key(if names.len() > 1 { "rds-shared" } else { "rds" }, name)?;
        for db in names {
            self.insert(
                self.key("rds-database", &format!("{name}/{db}"))?,
                json!(db),
                vec![key.clone()],
            )?;
        }
        self.insert(
            key,
            json!([
                row.text("Engine")?,
                row.text("EngineVersion")?,
                row.text("DBInstanceClass")?,
                row.text("MultiAZ")?.parse::<bool>().map_err(|_| BAD)?,
                row.text("AllocatedStorage")?
                    .parse::<u64>()
                    .map_err(|_| BAD)?,
                vpc,
                group.text("DBSubnetGroupName")?
            ]),
            deps,
        )
    }

    fn balancer(&mut self, row: &Element) -> Result<()> {
        let arn = row.text("LoadBalancerArn")?;
        self.arn(arn, "elasticloadbalancing", "loadbalancer/")?;
        let vpc = row.text("VpcId")?;
        let mut deps = Vec::new();
        for zone in row.child("AvailabilityZones")?.rows("member")? {
            deps.push(self.subnet(zone.text("SubnetId")?, vpc, Some(zone.text("ZoneName")?))?);
        }
        let kind = match row.text("Type")? {
            "application" => "alb",
            "network" => "nlb",
            "gateway" => "gwlb",
            _ => return Err(BAD),
        };
        self.insert(
            self.key(kind, arn)?,
            json!([row.text("LoadBalancerName")?, row.text("Scheme")?, vpc]),
            deps,
        )
    }

    async fn ecs(&mut self, api: &mut Export<'_>) -> Result<()> {
        for value in api.ecs(Ecs::Clusters, json!({})).await? {
            let cluster = value.as_str().ok_or(BAD)?;
            let name = label(self.arn(cluster, "ecs", "cluster/")?)?;
            let key = self.key("ecs-cluster", cluster)?;
            self.insert(key.clone(), json!(name), vec![])?;
            let mut services = BTreeMap::new();
            for service in [true, false] {
                let (list, field, prefix, batch) = if service {
                    (Ecs::Services, "services", "service/", 10)
                } else {
                    (Ecs::Tasks, "tasks", "task/", 100)
                };
                let arns = api.ecs(list, json!({"cluster":cluster})).await?;
                let mut seen = BTreeSet::new();
                for chunk in arns.chunks(batch) {
                    let mut requested = BTreeSet::new();
                    for item in chunk {
                        let arn = item.as_str().ok_or(BAD)?;
                        let path = self.arn(arn, "ecs", prefix)?;
                        if let Some((parent, child)) = path.split_once('/') {
                            if parent != name {
                                return Err(BAD);
                            }
                            label(child)?;
                        } else {
                            label(path)?;
                        }
                        if !seen.insert(arn) {
                            return Err(BAD);
                        }
                        requested.insert(arn);
                    }
                    let action = if service {
                        Ecs::DescribeServices
                    } else {
                        Ecs::DescribeTasks
                    };
                    let results = api
                        .ecs(
                            action,
                            json!({"cluster":cluster,(field):chunk,"include":["TAGS"]}),
                        )
                        .await?;
                    for row in results {
                        let arn = text(&row, if service { "serviceArn" } else { "taskArn" })?;
                        if !requested.remove(arn) || text(&row, "clusterArn")? != cluster {
                            return Err(BAD);
                        }
                        let mut deps = vec![key.clone()];
                        let kind = if service { "ecs-service" } else { "ecs-task" };
                        let resource = self.key(kind, arn)?;
                        let definition = text(
                            &row,
                            if service {
                                "taskDefinition"
                            } else {
                                "taskDefinitionArn"
                            },
                        )?;
                        self.arn(definition, "ecs", "task-definition/")?;
                        if service {
                            let service_name = label(text(&row, "serviceName")?)?;
                            if services
                                .insert(service_name.to_owned(), resource.clone())
                                .is_some()
                            {
                                return Err(BAD);
                            }
                            for field in ["desiredCount", "runningCount"] {
                                row[field]
                                    .as_u64()
                                    .and_then(|n| u32::try_from(n).ok())
                                    .ok_or(BAD)?;
                            }
                            self.service_edges(&row, &mut deps)?;
                        } else {
                            if let Some(s) = row["group"]
                                .as_str()
                                .and_then(|g| g.strip_prefix("service:"))
                            {
                                deps.push(services.get(s).ok_or(BAD)?.clone());
                            }
                            if let Some(attachments) = row.get("attachments") {
                                for attachment in attachments.as_array().ok_or(BAD)? {
                                    if attachment["type"] == "ElasticNetworkInterface" {
                                        for detail in attachment["details"].as_array().ok_or(BAD)? {
                                            if detail["name"] == "subnetId" {
                                                deps.push(
                                                    self.key("subnet", text(detail, "value")?)?,
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        let launch = row
                            .get("capacityProviderName")
                            .or_else(|| row.get("launchType"));
                        if let Some(v) = launch {
                            label(v.as_str().ok_or(BAD)?)?;
                        } else if !service
                            || !row["capacityProviderStrategy"]
                                .as_array()
                                .is_some_and(|v| !v.is_empty())
                        {
                            return Err(BAD);
                        }
                        self.insert(
                            resource,
                            json!([
                                definition,
                                launch,
                                row["capacityProviderStrategy"],
                                row["desiredCount"],
                                row["runningCount"],
                                row["lastStatus"],
                                row["networkConfiguration"],
                                row["attachments"]
                            ]),
                            deps,
                        )?;
                    }
                    if !requested.is_empty() {
                        return Err(BAD);
                    }
                }
            }
        }
        Ok(())
    }

    fn service_edges(&self, row: &Value, deps: &mut Vec<ResourceKey>) -> Result<()> {
        if let Some(config) = row["networkConfiguration"].get("awsvpcConfiguration") {
            for subnet in config["subnets"].as_array().ok_or(BAD)? {
                deps.push(self.key("subnet", subnet.as_str().ok_or(BAD)?)?);
            }
            if let Some(groups) = config.get("securityGroups") {
                for group in groups.as_array().ok_or(BAD)? {
                    label(group.as_str().ok_or(BAD)?)?;
                }
            }
        }
        if let Some(tags) = row.get("tags") {
            for tag in tags.as_array().ok_or(BAD)? {
                if text(tag, "key")? == "arca:rds" {
                    for db in text(tag, "value")?.split(',') {
                        let shared = self.key("rds-shared", label(db)?)?;
                        deps.push(if self.nodes.contains_key(&shared) {
                            shared
                        } else {
                            self.key("rds", db)?
                        });
                    }
                }
            }
        }
        Ok(())
    }
}

pub async fn scan(
    http: &Http,
    scope: &Scope,
    region: &Id,
    creds: &Credentials,
) -> Result<Snapshot> {
    let mut api = Export::new(http, region, creds);
    let mut graph = Graph {
        scope,
        region,
        time: now_ms()?,
        nodes: Nodes::new(),
        subnets: Subnets::new(),
    };
    graph.network(&mut api).await?;
    graph.compute(&mut api).await?;
    for db in api.list(Query::Databases).await? {
        graph.database(&db)?;
    }
    for lb in api.list(Query::Balancers).await? {
        graph.balancer(&lb)?;
    }
    graph.ecs(&mut api).await?;
    let nodes = graph.nodes;
    if nodes
        .values()
        .flat_map(|obs| &obs.dependencies)
        .any(|dep| !nodes.contains_key(dep))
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
