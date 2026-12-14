use super::{
    Api, ApiResult as Result,
    Fault::{self, Unknown},
    Operation, Owner, ProviderProvision, ProviderRelease, ProviderScale, Recovery,
};
use arca_provider::{broker::Observation, wire::Spec};
use reqwest::Method;
use serde_json::{Value, json};

impl Operation {
    fn arm(&self) -> bool {
        matches!(&self.spec,Spec::Endpoint(e) if matches!(e.architecture.as_str(),"arm64"|"aarch64"))
    }

    fn function_arn(&self) -> String {
        self.intent
            .arn("lambda", &format!("function:{}", self.owner.name()))
    }

    fn function_path(&self) -> String {
        format!("/2015-03-31/functions/{}", self.owner.name())
    }

    fn function_matches(&self, row: &Value, owner: &Owner, role: &str) -> Result<()> {
        let Spec::Endpoint(e) = &self.spec else {
            return Err(Unknown);
        };
        if self.function_timeout(row, owner, role)? != e.timeout_ms.div_ceil(1000) {
            return Err(Unknown);
        }
        Ok(())
    }

    // A scale can change the timeout, but only on the verified previous function.
    fn function_timeout(&self, row: &Value, owner: &Owner, role: &str) -> Result<u64> {
        let cfg = &row["Configuration"];
        let vpc = &cfg["VpcConfig"];
        if cfg["FunctionArn"] != self.function_arn()
            || cfg["FunctionName"] != owner.name()
            || cfg["Architectures"] != json!([if self.arm() { "arm64" } else { "x86_64" }])
            || cfg["PackageType"] != "Image"
            || cfg["Role"] != role
            || vpc["SubnetIds"] != json!([self.intent.subnet])
            || vpc["SecurityGroupIds"] != json!([self.intent.security_group])
            || vpc["Ipv6AllowedForDualStack"] == true
            || row["Code"]["ResolvedImageUri"] != owner.image
            || row["Code"].get("Error").is_some_and(|v| !v.is_null())
            || row.get("TagsError").is_some_and(|v| !v.is_null())
            || !self.tags(owner)?.iter().all(|(k, v)| row["Tags"][k] == *v)
        {
            return Err(Unknown);
        }
        cfg["Timeout"]
            .as_u64()
            .filter(|t| (1..=900).contains(t))
            .ok_or(Unknown)
    }

    pub(super) async fn write_lambda(&self, api: &mut Api<'_>) -> Result<()> {
        let Spec::Endpoint(e) = &self.spec else {
            return Err(Unknown);
        };
        let name = self.owner.name();
        let path = self.function_path();
        let tags = self.tags(&self.owner)?;
        let mut lost = false;
        if self.action == ProviderProvision {
            let create = json!({"FunctionName":name,"PackageType":"Image","Role":api.role,
                "Code":{"ImageUri":self.intent.image},"Tags":tags,"Timeout":e.timeout_ms.div_ceil(1000),
                "Architectures":[if self.arm(){"arm64"}else{"x86_64"}],
                "VpcConfig":{"SubnetIds":[self.intent.subnet],"SecurityGroupIds":[self.intent.security_group],"Ipv6AllowedForDualStack":false}});
            match api
                .lambda(Method::POST, "/2015-03-31/functions", create)
                .await
            {
                Err(Fault::Stock) => return Err(Fault::Stock),
                Err(Unknown) => lost = true,
                Ok(_) => (),
            }
            // Only cap concurrency on the exact function we just created.
            let row = api
                .lambda(Method::GET, &path, Value::Null)
                .await?
                .ok_or(Unknown)?;
            self.function_matches(&row, &self.owner, api.role)?;
        } else {
            let old = self.intent.previous.as_ref().ok_or(Unknown)?;
            let Some(mut row) = api.lambda(Method::GET, &path, Value::Null).await? else {
                return Ok(());
            };
            if self.action == ProviderRelease {
                self.function_matches(&row, old, api.role)?;
                api.lambda(Method::DELETE, &path, Value::Null).await?;
                return Ok(());
            }
            let timeout = e.timeout_ms.div_ceil(1000);
            if self.function_timeout(&row, old, api.role)? != timeout {
                let revision = row["Configuration"]["RevisionId"].as_str().ok_or(Unknown)?;
                let config = json!({"Timeout":timeout,"RevisionId":revision});
                match api
                    .lambda(Method::PUT, &format!("{path}/configuration"), config)
                    .await
                {
                    Err(Unknown) => lost = true,
                    other => {
                        other?;
                    }
                };
                // Wait for the configuration and its new revision before updating code.
                for attempt in 0..5 {
                    if attempt != 0 {
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    }
                    row = api
                        .lambda(Method::GET, &path, Value::Null)
                        .await?
                        .ok_or(Unknown)?;
                    if row["Configuration"]["LastUpdateStatus"] != "InProgress" {
                        break;
                    }
                }
                if row["Configuration"]["LastUpdateStatus"] != "Successful" {
                    return Err(Unknown);
                }
                self.function_matches(&row, old, api.role)?;
            }
            if old.image != self.intent.image {
                let revision = row["Configuration"]["RevisionId"].as_str().ok_or(Unknown)?;
                let code = json!({"ImageUri":self.intent.image,"RevisionId":revision});
                match api.lambda(Method::PUT, &format!("{path}/code"), code).await {
                    Err(Unknown) => {
                        let current = api
                            .lambda(Method::GET, &path, Value::Null)
                            .await?
                            .ok_or(Unknown)?;

                        if current["Code"]["ResolvedImageUri"] != self.intent.image
                            || current["Tags"] != row["Tags"]
                            || current["Configuration"]["FunctionArn"] != self.function_arn()
                        {
                            return Err(Unknown);
                        }
                        lost = true;
                    }
                    other => {
                        other?;
                    }
                }
            }
        }
        let limit = json!({"ReservedConcurrentExecutions":e.placement.scale.max});
        let cap = format!("/2017-10-31/functions/{name}/concurrency");
        let result = api.lambda(Method::PUT, &cap, limit.clone()).await;
        if self.action == ProviderScale {
            // Never move the fence past a failed update. A lost response
            // requires independent evidence before tagging this revision.
            if let Err(fault) = result {
                if matches!(fault, Fault::Stock) {
                    return Err(fault);
                }
                let current = api
                    .lambda(Method::GET, &path, Value::Null)
                    .await?
                    .ok_or(Unknown)?;
                let old = self.intent.previous.as_ref().ok_or(Unknown)?;
                if current["Concurrency"] != limit
                    || current["Code"]["ResolvedImageUri"] != self.intent.image
                    || current["Configuration"]["FunctionArn"] != self.function_arn()
                    || !self
                        .tags(old)?
                        .iter()
                        .all(|(k, v)| current["Tags"][k] == *v)
                {
                    return Err(Unknown);
                }
                lost = true;
            }
            api.lambda(
                Method::POST,
                &format!("/2017-03-31/tags/{}", self.function_arn()),
                json!({"Tags":tags}),
            )
            .await?;
        } else {
            result?;
        }
        if lost {
            return Err(Unknown);
        }
        Ok(())
    }

    pub(super) async fn observe_lambda(&self, api: &mut Api<'_>) -> Result<Observation> {
        let Some(row) = api
            .lambda(Method::GET, &self.function_path(), Value::Null)
            .await?
        else {
            return if self.action == ProviderRelease
                || matches!(self.recovery, Recovery::Cleanup | Recovery::Closed)
            {
                Ok(Observation::Absent)
            } else {
                Err(Unknown)
            };
        };
        if self.action == ProviderRelease
            || row["Configuration"]["State"] != "Active"
            || row["Configuration"]["LastUpdateStatus"] != "Successful"
        {
            return Err(Unknown);
        }
        if self.action == ProviderScale
            && matches!(self.recovery, Recovery::Rejected | Recovery::Closed)
        {
            self.function_matches(
                &row,
                self.intent.previous.as_ref().ok_or(Unknown)?,
                api.role,
            )?;
            return Ok(Observation::Absent);
        }
        self.function_matches(&row, &self.owner, api.role)?;
        if row["Concurrency"]["ReservedConcurrentExecutions"] != self.spec.placement().scale.max {
            return Err(Unknown);
        }
        Ok(self.receipt())
    }

    fn service_arn(&self) -> String {
        self.intent
            .arn("ecs", &format!("service/default/{}", self.owner.name()))
    }

    fn ecs_tags(&self) -> Result<Vec<Value>> {
        Ok(self
            .tags(&self.owner)?
            .into_iter()
            .map(|(k, v)| json!({"key":k,"value":v}))
            .collect())
    }

    fn check_tags(&self, row: &Value, owner: &Owner) -> Result<()> {
        let tags = row["tags"].as_array().ok_or(Unknown)?;
        for (key, value) in self.tags(owner)? {
            let mut found = tags.iter().filter(|t| t["key"] == key);
            if found.next().is_none_or(|t| t["value"] != value) || found.next().is_some() {
                return Err(Unknown);
            }
        }
        Ok(())
    }

    fn spot_network(&self) -> Value {
        json!({"awsvpcConfiguration":{"subnets":[self.intent.subnet],"securityGroups":[self.intent.security_group],"assignPublicIp":"DISABLED"}})
    }

    async fn service(&self, api: &mut Api<'_>) -> Result<Option<Value>> {
        let page = api
            .ecs(
                "DescribeServices",
                json!({"cluster":"default","services":[self.service_arn()],"include":["TAGS"]}),
            )
            .await?;
        let rows = page["services"].as_array().ok_or(Unknown)?;
        let failures = page["failures"].as_array().ok_or(Unknown)?;
        match (rows.as_slice(), failures.as_slice()) {
            ([], [f]) if f["arn"] == self.service_arn() && f["reason"] == "MISSING" => Ok(None),
            ([s], [])
                if s["serviceArn"] == self.service_arn()
                    && s["serviceName"] == self.owner.name() =>
            {
                if s["status"] == "INACTIVE" && s["runningCount"] == 0 && s["pendingCount"] == 0 {
                    return Ok(None);
                }
                let strategy = s["capacityProviderStrategy"].as_array().ok_or(Unknown)?;
                if s["status"] != "ACTIVE"
                    || strategy.len() != 1
                    || strategy[0]["capacityProvider"] != "FARGATE_SPOT"
                    || strategy[0]["weight"] != 1
                    || s["networkConfiguration"] != self.spot_network()
                {
                    return Err(Unknown);
                }
                Ok(Some(s.clone()))
            }
            _ => Err(Unknown),
        }
    }

    async fn definition(&self, api: &mut Api<'_>, owner: &Owner) -> Result<Option<String>> {
        let name = owner.name();
        let list = api
            .ecs(
                "ListTaskDefinitions",
                json!({"familyPrefix":name,"status":"ACTIVE"}),
            )
            .await?;
        let arns = list["taskDefinitionArns"].as_array().ok_or(Unknown)?;
        if arns.is_empty() {
            return Ok(None);
        }
        let [arn] = arns.as_slice() else {
            return Err(Unknown);
        };
        let arn = arn.as_str().ok_or(Unknown)?;
        let prefix = self.intent.arn("ecs", &format!("task-definition/{name}:"));
        if !arn
            .strip_prefix(&prefix)
            .is_some_and(|n| n.parse::<u32>().is_ok_and(|v| v > 0))
        {
            return Err(Unknown);
        }
        let row = api
            .ecs(
                "DescribeTaskDefinition",
                json!({"taskDefinition":arn,"include":["TAGS"]}),
            )
            .await?;
        self.check_tags(&row, owner)?;
        let task = &row["taskDefinition"];
        let containers = task["containerDefinitions"].as_array().ok_or(Unknown)?;
        if task["taskDefinitionArn"] != arn
            || task["family"] != name
            || task["status"] != "ACTIVE"
            || task["networkMode"] != "awsvpc"
            || task["requiresCompatibilities"] != json!(["FARGATE"])
            || task["executionRoleArn"] != api.role
            || task["taskRoleArn"] != api.role
            || task["runtimePlatform"]["cpuArchitecture"]
                != if self.arm() { "ARM64" } else { "X86_64" }
            || containers.len() != 1
            || containers[0]["image"] != owner.image
            || containers[0]["privileged"] == true
        {
            return Err(Unknown);
        }
        Ok(Some(arn.into()))
    }

    pub(super) async fn write_spot(&mut self, api: &mut Api<'_>) -> Result<()> {
        let name = self.owner.name();
        let tags = self.ecs_tags()?;
        if self.action == ProviderProvision {
            let task = json!({"family":name,"networkMode":"awsvpc","requiresCompatibilities":["FARGATE"],
                "runtimePlatform":{"operatingSystemFamily":"LINUX","cpuArchitecture":if self.arm(){"ARM64"}else{"X86_64"}},
                "executionRoleArn":api.role,"taskRoleArn":api.role,"cpu":"256","memory":"512",
                "containerDefinitions":[{"name":"worker","image":self.intent.image,"essential":true}],"tags":tags});
            self.recovery = Recovery::PrerequisiteOnly;
            api.ecs("RegisterTaskDefinition", task).await?;
            let arn = self.definition(api, &self.owner).await?.ok_or(Unknown)?;
            self.recovery = Recovery::Observe;
            let service = json!({
                "cluster": "default", "serviceName": name,
                "clientToken": &self.owner.external.to_hex()[..36], "taskDefinition": arn,
                "desiredCount": self.intent.desired, "tags": tags,
                "capacityProviderStrategy": [{"capacityProvider":"FARGATE_SPOT","weight":1}],
                "networkConfiguration": self.spot_network()
            });
            api.ecs("CreateService", service).await?;
        } else {
            let old = self.intent.previous.as_ref().ok_or(Unknown)?;
            let service = self.service(api).await?;
            if let Some(row) = service {
                self.check_tags(&row, old)?;
                let arn = self.definition(api, old).await?.ok_or(Unknown)?;
                if row["taskDefinition"] != arn {
                    return Err(Unknown);
                }
                if self.action == ProviderScale {
                    let update = json!({"cluster":"default","service":name,"desiredCount":self.intent.desired});
                    let result = api.ecs("UpdateService", update).await;
                    match &result {
                        Err(Fault::Stock) => return Err(Fault::Stock),
                        Err(Unknown) => {
                            let current = self.service(api).await?.ok_or(Unknown)?;
                            self.check_tags(&current, old)?;
                            if current["taskDefinition"] != arn
                                || current["desiredCount"] != self.intent.desired
                            {
                                return Err(Unknown);
                            }
                        }
                        Ok(_) => (),
                    }
                    for resource in [arn, self.service_arn()] {
                        api.ecs("TagResource", json!({"resourceArn":resource,"tags":tags}))
                            .await?;
                    }
                    result?;
                    return Ok(());
                }
                self.recovery = Recovery::Cleanup;
                api.ecs(
                    "DeleteService",
                    json!({"cluster":"default","service":name,"force":true}),
                )
                .await?;
            } else if self.action == ProviderRelease {
                self.recovery = Recovery::Cleanup;
            }
        }
        Ok(())
    }

    pub(super) async fn observe_spot(&mut self, api: &mut Api<'_>) -> Result<Observation> {
        let old = self.intent.previous.as_ref().unwrap_or(&self.owner);
        let Some(row) = self.service(api).await? else {
            if self.action != ProviderRelease && self.recovery == Recovery::Observe {
                return Err(Unknown);
            }
            if let Some(arn) = self.definition(api, old).await? {
                if matches!(
                    self.recovery,
                    Recovery::Cleanup | Recovery::PrerequisiteOnly
                ) {
                    self.recovery = Recovery::Cleanup;
                    api.ecs("DeregisterTaskDefinition", json!({"taskDefinition":arn}))
                        .await?;
                    if self.definition(api, old).await?.is_none() {
                        return Ok(Observation::Absent);
                    }
                }
                return Err(Unknown);
            }
            return if self.action == ProviderRelease
                || matches!(self.recovery, Recovery::Cleanup | Recovery::Closed)
            {
                Ok(Observation::Absent)
            } else {
                Err(Unknown)
            };
        };
        if self.action == ProviderRelease {
            return Err(Unknown);
        }
        let rejected = self.action == ProviderScale
            && matches!(self.recovery, Recovery::Rejected | Recovery::Closed);
        let owner = if rejected { old } else { &self.owner };
        self.check_tags(&row, owner)?;
        if row["taskDefinition"] != self.definition(api, owner).await?.ok_or(Unknown)? {
            return Err(Unknown);
        }
        if rejected {
            return Ok(Observation::Absent);
        }
        if row["desiredCount"] != self.intent.desired {
            return Err(Unknown);
        }
        Ok(self.receipt())
    }
}
