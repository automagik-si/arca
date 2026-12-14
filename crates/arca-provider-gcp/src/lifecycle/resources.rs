use super::{Operation, Owner, ProviderProvision, ProviderRelease, ProviderScale, Recovery};
use crate::gcp::{Http, bounded_json};
use arca_provider::{
    broker::Observation::{self, *},
    wire::Digest,
};
use reqwest::Method;
use serde_json::{Value, json};

use Failure::{Invalid, Stock, Uncertain};
pub(super) enum Failure {
    Invalid,
    Uncertain,
    Stock,
}
type Result<T> = std::result::Result<T, Failure>;

pub(super) struct Api {
    pub http: Http,
    pub token: String,
    pub runtime_account: String,
}

struct Resource {
    service: &'static str,
    collection: String,
    name: String,
}

fn request_id(external: &Digest, method: &Method, path: &str) -> String {
    let mut id = Digest::of(
        &[
            external.0.as_slice(),
            method.as_str().as_bytes(),
            path.as_bytes(),
        ]
        .concat(),
    );
    id.0[6] = (id.0[6] & 15) | 0x40;
    id.0[8] = (id.0[8] & 63) | 0x80;
    let h = id.to_hex();
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

impl Resource {
    fn path(&self) -> String {
        format!("{}/{}", self.collection, self.name)
    }

    async fn get(&self, api: &Api) -> Result<Option<Value>> {
        let url = api
            .http
            .api(self.service, &self.path())
            .map_err(|_| Uncertain)?;
        let response = api
            .http
            .client
            .get(url)
            .bearer_auth(&api.token)
            .send()
            .await
            .map_err(|_| Uncertain)?;
        if response.status() == 404 {
            return Ok(None);
        }
        let (value, _) = crate::gcp::body::<Value>(response, 1 << 20)
            .await
            .map_err(|_| Uncertain)?;
        if !value.is_object() || value.get("error").is_some() {
            return Err(Uncertain);
        }
        Ok(Some(value))
    }

    async fn write(
        &self,
        api: &Api,
        external: &Digest,
        method: Method,
        data: &Value,
    ) -> Result<()> {
        let path = if method == Method::POST {
            self.collection.clone()
        } else {
            self.path()
        };
        let mut url = api.http.api(self.service, &path).map_err(|_| Uncertain)?;
        if self.service == "compute" {
            url.query_pairs_mut()
                .append_pair("requestId", &request_id(external, &method, &path));
        } else if method == Method::POST {
            url.query_pairs_mut().append_pair("serviceId", &self.name);
        } else if method == Method::PATCH {
            url.query_pairs_mut()
                .append_pair("updateMask", "labels,template,ingress");
        } else {
            url.query_pairs_mut()
                .append_pair("etag", data["etag"].as_str().ok_or(Uncertain)?);
        }
        let mut request = api
            .http
            .client
            .request(method.clone(), url)
            .bearer_auth(&api.token);
        if method != Method::DELETE {
            request = request
                .header("Content-Type", "application/json")
                .body(data.to_string());
        }
        let response = request.send().await.map_err(|_| Uncertain)?;
        let status = response.status();
        if method == Method::DELETE && (status == 404 || status == 204) {
            return Ok(());
        }
        let (value, _) = bounded_json::<Value>(response, 1 << 20)
            .await
            .map_err(|_| Uncertain)?;
        if status.is_success() && value.is_object() && value.get("error").is_none() {
            return Ok(());
        }
        let error = &value["error"];
        let stock = |code: &Value| {
            matches!(
                code.as_str(),
                Some("ZONE_RESOURCE_POOL_EXHAUSTED" | "RESOURCE_EXHAUSTED")
            )
        };
        if method != Method::DELETE
            && (stock(&error["status"])
                || stock(&error["code"])
                || matches!(status.as_u16(), 409 | 503)
                    && error["message"].as_str().is_some_and(|message| {
                        message.contains("ZONE_RESOURCE_POOL_EXHAUSTED")
                            || message.contains("RESOURCE_EXHAUSTED")
                    })
                || error["errors"].as_array().is_some_and(|items| {
                    items
                        .iter()
                        .any(|e| stock(&e["reason"]) || stock(&e["code"]))
                }))
        {
            // Still require independent absence checks for every owned asset.
            return Err(Stock);
        }
        Err(Uncertain)
    }
}

impl Owner {
    fn labels(&self) -> Value {
        json!({"arca-op":&self.external.to_hex()[..48],"arca-fence":format!("{}-{}",self.fence.0,self.fence.1)})
    }

    fn owns(&self, row: &Value) -> bool {
        let labels = self.labels();
        row["labels"]["arca-op"] == labels["arca-op"]
            && row["labels"]["arca-fence"] == labels["arca-fence"]
    }

    // Compute v1 reservations have a description but no labels map.
    fn tags(&self) -> String {
        format!(
            "arca-op={} arca-fence={}-{}",
            self.external.to_hex(),
            self.fence.0,
            self.fence.1
        )
    }
}

impl Operation {
    fn resource(&self, collection: &str, name: String) -> Resource {
        let project = self.intent.target.scope.provider_account.as_str();
        if let Some(vm) = &self.intent.vm {
            Resource {
                service: "compute",
                collection: format!(
                    "compute/v1/projects/{project}/zones/{}/{collection}",
                    vm.zone
                ),
                name,
            }
        } else {
            let region = self.intent.target.region.as_str();
            Resource {
                service: "run",
                collection: format!("v2/projects/{project}/locations/{region}/services"),
                name,
            }
        }
    }

    fn disk(&self) -> Resource {
        self.resource("disks", format!("{}-boot", self.owner.name()))
    }

    fn reservation(&self) -> Option<Resource> {
        let cap = self.intent.vm.as_ref()?.capacity.as_ref()?;
        Some(self.resource(
            "reservations",
            format!("{}-{}", cap.reservation, self.owner.name()),
        ))
    }

    fn subnet(&self) -> String {
        let key = &self.intent.target;
        format!(
            "projects/{}/regions/{}/subnetworks/{}",
            key.scope.provider_account.as_str(),
            self.intent.region(),
            self.intent.subnet
        )
    }

    fn service(&self, api: &Api) -> Value {
        let mut template = json!({
            "labels":self.owner.labels(),
            "annotations":{"arca-attestation":self.attestation,"arca-operation":self.owner.external},
            "serviceAccount":api.runtime_account,
            "scaling":{"minInstanceCount":0,"maxInstanceCount":self.scale.max},
            "maxInstanceRequestConcurrency":self.scale.concurrency,
            "vpcAccess":{"egress":"ALL_TRAFFIC","networkInterfaces":[{"subnetwork":self.subnet()}]},
            "containers":[{"image":self.intent.image}]
        });
        if let Some(gpu) = &self.gpu {
            let (cpu, mem) = if gpu.as_str() == "nvidia-l4" {
                ("4", "16Gi")
            } else {
                ("20", "80Gi")
            };
            template["containers"][0]["resources"] =
                json!({"limits":{"cpu":cpu,"memory":mem,"nvidia.com/gpu":"1"},"cpuIdle":false});
            template["nodeSelector"] = json!({"accelerator":gpu});
            template["gpuZonalRedundancyDisabled"] = json!(true);
        }
        json!({"labels":self.owner.labels(),"ingress":"INGRESS_TRAFFIC_INTERNAL_ONLY","template":template})
    }

    fn startup(&self) -> String {
        let gpu = if self.gpu.is_some() {
            " --gpus all"
        } else {
            ""
        };
        format!(
            "#!/bin/sh\nset -eu\nif docker container inspect arca >/dev/null 2>&1; then exec docker start arca; fi\nexec docker run -d --name arca --restart always -v arca-state:/state{gpu} '{}'\n",
            self.intent.image
        )
    }

    fn instance(&self, api: &Api) -> Result<Value> {
        let vm = self.intent.vm.as_ref().ok_or(Invalid)?;
        let mut disk = json!({"diskName":self.disk().name,"labels":self.owner.labels(),
            "sourceImage":format!("global/images/{}",vm.boot_image)});
        if self.disk_gib != 0 {
            disk["diskSizeGb"] = json!(self.disk_gib.to_string());
        }
        if vm.machine.starts_with("c4a-") || vm.machine.starts_with("g4-") {
            disk["diskType"] = json!(format!("zones/{}/diskTypes/hyperdisk-balanced", vm.zone));
        }
        let mut body = json!({
            "name":self.owner.name(),"labels":self.owner.labels(),
            "machineType":format!("zones/{}/machineTypes/{}",vm.zone,vm.machine),
            "networkInterfaces":[{"subnetwork":self.subnet(),"stackType":"IPV4_ONLY"}],
            "disks":[{"boot":true,"autoDelete":false,"type":"PERSISTENT","initializeParams":disk}],
            "serviceAccounts":[{"email":api.runtime_account,"scopes":["https://www.googleapis.com/auth/devstorage.read_only"]}],
            "metadata":{"items":[{"key":"arca-image","value":self.intent.image},
                {"key":"arca-attestation","value":self.attestation},{"key":"arca-operation","value":self.owner.external},
                {"key":"startup-script","value":self.startup()}]}
        });
        if let Some(cap) = &vm.capacity {
            body["guestAccelerators"] = json!([{"acceleratorType":format!("zones/{}/acceleratorTypes/{}",vm.zone,cap.accelerator),"acceleratorCount":cap.count}]);
            body["scheduling"] = json!({"onHostMaintenance":"TERMINATE"});
            body["reservationAffinity"] = json!({"consumeReservationType":"SPECIFIC_RESERVATION",
                "key":"compute.googleapis.com/reservation-name","values":[self.reservation().ok_or(Invalid)?.name]});
        }
        Ok(body)
    }

    fn matches(&self, row: &Value, owner: &Owner, api: &Api) -> bool {
        if !owner.owns(row) {
            return false;
        }
        if let Some(vm) = &self.intent.vm {
            let Some(items) = row["metadata"]["items"].as_array() else {
                return false;
            };
            let item = |key: &str, expected: &str| {
                let mut values = items.iter().filter(|v| v["key"] == key);
                values.next().is_some_and(|v| v["value"] == expected) && values.next().is_none()
            };
            let nics = &row["networkInterfaces"];
            let nic = &nics[0];
            let disk = self.disk().path();
            let accelerators = &row["guestAccelerators"];
            let capacity_matches = match &vm.capacity {
                None => row
                    .get("guestAccelerators")
                    .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty)),
                Some(cap) => {
                    accelerators.as_array().is_some_and(|a| a.len() == 1)
                        && accelerators[0]["acceleratorCount"] == cap.count
                        && accelerators[0]["acceleratorType"]
                            .as_str()
                            .is_some_and(|s| {
                                s.ends_with(&format!("/acceleratorTypes/{}", cap.accelerator))
                            })
                        && row["reservationAffinity"]["consumeReservationType"]
                            == "SPECIFIC_RESERVATION"
                        && self.reservation().is_some_and(|r| {
                            row["reservationAffinity"]["values"] == json!([r.name])
                        })
                }
            };
            row["name"] == owner.name()
                && capacity_matches
                && row["disks"][0]["boot"] == true
                && row["disks"][0].get("autoDelete").is_none_or(|v| v == false)
                && row["disks"]
                    .as_array()
                    .is_some_and(|disks| disks.iter().skip(1).all(|d| d["type"] == "SCRATCH"))
                && row["disks"][0]["source"]
                    .as_str()
                    .is_some_and(|s| s.ends_with(&format!("/{disk}")))
                && row["machineType"]
                    .as_str()
                    .is_some_and(|s| s.ends_with(&format!("/machineTypes/{}", vm.machine)))
                && nics.as_array().is_some_and(|a| a.len() == 1)
                && nic.get("accessConfigs").is_none()
                && nic.get("ipv6AccessConfigs").is_none()
                && nic["subnetwork"]
                    .as_str()
                    .is_some_and(|s| s.ends_with(&self.subnet()))
                && row["advancedMachineFeatures"]
                    .get("enableNestedVirtualization")
                    .is_none_or(|v| v == false)
                && item("startup-script", &self.startup())
                && row["serviceAccounts"][0]["email"] == api.runtime_account
                && item("arca-image", &self.intent.image)
                && item("arca-attestation", &self.attestation.to_hex())
                && item("arca-operation", &owner.external.to_hex())
        } else {
            let t = &row["template"];
            let resource = self.resource("services", owner.name());
            row["name"] == resource.path().trim_start_matches("v2/")
                && row["ingress"] == "INGRESS_TRAFFIC_INTERNAL_ONLY"
                && row["scaling"]
                    .get("minInstanceCount")
                    .is_none_or(|v| v == 0)
                && row["scaling"]["scalingMode"] != "MANUAL"
                && t["containers"][0]["resources"]["limits"]["nvidia.com/gpu"]
                    == if self.gpu.is_some() {
                        json!("1")
                    } else {
                        Value::Null
                    }
                && owner.owns(t)
                && t["annotations"]["arca-operation"] == owner.external.to_hex()
                && t["annotations"]["arca-attestation"] == self.attestation.to_hex()
                && t["containers"].as_array().is_some_and(|a| a.len() == 1)
                && t["containers"][0]["image"] == self.intent.image
                && t["serviceAccount"] == api.runtime_account
                && t["vpcAccess"]["egress"] == "ALL_TRAFFIC"
                && t["vpcAccess"]["networkInterfaces"][0]["subnetwork"] == self.subnet()
                && t["scaling"].get("minInstanceCount").is_none_or(|v| v == 0)
                && t["nodeSelector"]["accelerator"] == json!(self.gpu)
        }
    }

    async fn provision(&mut self, api: &Api, primary: &Resource) -> Result<()> {
        let external = &self.owner.external;
        if let Some(vm) = &self.intent.vm {
            if let Some(cap) = &vm.capacity {
                let reservation = self.reservation().ok_or(Invalid)?;
                let data = json!({"name":reservation.name,"description":self.owner.tags(),"specificReservationRequired":true,
                    "specificReservation":{"count":"1","instanceProperties":{"machineType":vm.machine,
                        "guestAccelerators":[{"acceleratorType":cap.accelerator,"acceleratorCount":cap.count}]}}});
                self.recovery = Recovery::ReservationOnly;
                reservation
                    .write(api, external, Method::POST, &data)
                    .await?;
                // An insert is asynchronous. Never send an instance insert
                // until the specific capacity is visible and ready.
                let mut ready = false;
                for attempt in 0..5 {
                    if attempt > 0 {
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    }
                    if let Some(row) = reservation.get(api).await? {
                        if row["description"] != self.owner.tags()
                            || row["name"] != reservation.name
                        {
                            return Err(Invalid);
                        }
                        if row["status"] == "READY" {
                            ready = true;
                            break;
                        }
                    }
                }
                if !ready {
                    return Err(Uncertain);
                }
                self.recovery = Recovery::Observe;
            }
            primary
                .write(api, external, Method::POST, &self.instance(api)?)
                .await
        } else {
            primary
                .write(api, external, Method::POST, &self.service(api))
                .await
        }
    }

    async fn residuals(&mut self, api: &Api) -> Result<Observation> {
        if self.intent.vm.is_none() {
            return Ok(Absent);
        }
        let owner = self.intent.previous.as_ref().unwrap_or(&self.owner);
        let disk = self.disk();
        if let Some(row) = disk.get(api).await? {
            if !owner.owns(&row) || row["name"] != disk.name {
                return Err(Invalid);
            }
            if self.recovery == Recovery::Cleanup {
                disk.write(api, &self.owner.external, Method::DELETE, &Value::Null)
                    .await?;
            }
            return Ok(ResidualDisk);
        }
        if let Some(reservation) = self.reservation()
            && let Some(row) = reservation.get(api).await?
        {
            if row["description"] != owner.tags() || row["name"] != reservation.name {
                return Err(Invalid);
            }
            if matches!(self.recovery, Recovery::Cleanup | Recovery::ReservationOnly) {
                self.recovery = Recovery::Cleanup;
                reservation
                    .write(api, &self.owner.external, Method::DELETE, &Value::Null)
                    .await?;
            }
            return Ok(ResidualReservation);
        }
        if self.recovery == Recovery::ReservationOnly {
            // The timed-out reservation insert may still materialize.
            return Ok(Unknown);
        }
        Ok(Absent)
    }

    pub(super) async fn run(&mut self, api: &Api, dispatch: bool) -> Result<Observation> {
        let primary = self.resource("instances", self.owner.name());
        if dispatch {
            match self.action {
                ProviderProvision => match self.provision(api, &primary).await {
                    Err(Stock) => self.recovery = Recovery::Cleanup,
                    other => other?,
                },
                ProviderScale | ProviderRelease => {
                    let external = &self.owner.external;
                    let old = self.intent.previous.as_ref().ok_or(Invalid)?;
                    let current = primary.get(api).await?;
                    if self.action == ProviderRelease {
                        self.recovery = Recovery::Cleanup;
                    }
                    if let Some(row) = current {
                        if !self.matches(&row, old, api) {
                            self.recovery = Recovery::Observe;
                            return Err(Invalid);
                        }
                        if self.action == ProviderRelease {
                            primary.write(api, external, Method::DELETE, &row).await?;
                        } else {
                            let mut update = self.service(api);
                            update["name"] = json!(primary.path().trim_start_matches("v2/"));
                            update["etag"] = json!(row["etag"].as_str().ok_or(Uncertain)?);
                            match primary.write(api, external, Method::PATCH, &update).await {
                                Err(Stock) => self.recovery = Recovery::ScaleRejected,
                                other => other?,
                            }
                        }
                    } else if self.action == ProviderScale {
                        return Err(Uncertain);
                    }
                }
                _ => return Err(Invalid),
            }
        }
        let Some(row) = primary.get(api).await? else {
            if self.action == ProviderRelease || self.recovery != Recovery::Observe {
                return self.residuals(api).await;
            }
            // An accepted or lost asynchronous insert may not be visible yet.
            return Ok(Unknown);
        };
        if self.action == ProviderScale
            && matches!(self.recovery, Recovery::ScaleRejected | Recovery::Closed)
            && self.matches(&row, self.intent.previous.as_ref().ok_or(Invalid)?, api)
            && row["reconciling"] != true
        {
            // The rejected revision never replaced the previous service.
            return Ok(Absent);
        }
        if self.action == ProviderRelease || self.recovery != Recovery::Observe {
            return Ok(Unknown);
        }
        if !self.matches(&row, &self.owner, api) {
            return Ok(Unknown);
        }
        if let Some(vm) = &self.intent.vm {
            let Some(disk) = self.disk().get(api).await? else {
                return Ok(Unknown);
            };
            if row["status"] != "RUNNING"
                || !self.owner.owns(&disk)
                || disk["name"] != self.disk().name
                || !disk["sourceImage"].as_str().is_some_and(|s| {
                    s == format!("global/images/{}", vm.boot_image)
                        || s.ends_with(&format!(
                            "/projects/{}/global/images/{}",
                            self.intent.target.scope.provider_account.as_str(),
                            vm.boot_image
                        ))
                })
            {
                return Ok(Unknown);
            }
        } else if row["reconciling"] == true
            || row["terminalCondition"]["state"] != "CONDITION_SUCCEEDED"
            || row["template"]["scaling"]["maxInstanceCount"] != self.scale.max
        {
            return Ok(Unknown);
        }
        Ok(Confirmed(Digest::of(
            &[self.owner.external.0, self.attestation.0].concat(),
        )))
    }
}
