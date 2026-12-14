use super::{
    Api, ApiResult as Result, Fault::Unknown, Operation, Owner, ProviderRelease, Recovery, Vm,
    profile::identifier,
};
use crate::xml::Element;
use arca_provider::{broker::Observation, wire::Spec};
use base64::{Engine as _, engine::general_purpose::STANDARD};

type Params = Vec<(String, String)>;

fn unique_row(doc: Element, name: &str) -> Result<Option<Element>> {
    match doc.child(name)?.rows("item")? {
        [] => Ok(None),
        [_] => Ok(doc
            .children
            .into_iter()
            .find(|c| c.name == name)
            .and_then(|mut set| set.children.pop())),
        _ => Err(Unknown),
    }
}

impl Operation {
    fn vm(&self) -> Result<&Vm> {
        self.intent.vm.as_ref().ok_or(Unknown)
    }

    fn vm_owner(&self) -> &Owner {
        self.intent.previous.as_ref().unwrap_or(&self.owner)
    }

    fn user_data(&self) -> Result<String> {
        let gpu = if self.vm()?.capacity.is_some() {
            " --gpus all"
        } else {
            ""
        };
        Ok(STANDARD.encode(format!("#!/bin/sh\nset -eu\nexec docker run -d --restart always --name arca -v arca-state:/state{gpu} '{}'\n",self.intent.image)))
    }

    fn launch_tags(&self, params: &mut Params, kinds: &[&str]) -> Result<()> {
        let tags = self.tags(&self.owner)?;
        for (i, kind) in kinds.iter().enumerate() {
            // CreateCapacityReservation uses the plural query parameter.
            let key = if *kind == "capacity-reservation" {
                "TagSpecifications"
            } else {
                "TagSpecification"
            };
            let base = format!("{key}.{}", i + 1);
            params.push((format!("{base}.ResourceType"), kind.to_string()));
            for (j, (key, value)) in tags.iter().enumerate() {
                params.push((format!("{base}.Tag.{}.Key", j + 1), key.to_string()));
                params.push((format!("{base}.Tag.{}.Value", j + 1), value.clone()));
            }
        }
        Ok(())
    }

    // A single tagged result is expected. A truncated page, duplicate tag,
    // or foreign row cannot prove either identity or absence.
    async fn find(&self, api: &mut Api<'_>, action: &str, set: &str) -> Result<Option<Element>> {
        let owner = self.vm_owner();
        let filter = match (action, &self.vm()?.instance_id) {
            // A removed owner tag cannot make a known instance disappear.
            ("DescribeInstances", Some(id)) => ("instance-id", id.clone()),
            _ => ("tag:arca:op", owner.external.to_hex()),
        };
        let doc = api
            .ec2(
                action,
                &[
                    ("Filter.1.Name".into(), filter.0.into()),
                    ("Filter.1.Value.1".into(), filter.1),
                ],
            )
            .await?;
        doc.only(&[set, "requestId"])?;
        let Some(mut row) = unique_row(doc, set)? else {
            return Ok(None);
        };
        if action == "DescribeInstances" {
            if row.text("ownerId")? != self.intent.target.scope.provider_account.as_str() {
                return Err(Unknown);
            }
            row = unique_row(row, "instancesSet")?.ok_or(Unknown)?;
        }
        let tags = row.child("tagSet")?.rows("item")?;
        for (k, v) in self.tags(owner)? {
            let mut found = tags.iter().filter(|t| t.text("key") == Ok(k));
            if found.next().ok_or(Unknown)?.text("value")? != v || found.next().is_some() {
                return Err(Unknown);
            }
        }
        Ok(Some(row))
    }

    async fn reservation(&self, api: &mut Api<'_>) -> Result<Option<String>> {
        let vm = self.vm()?;
        if vm.capacity.is_none() {
            return Ok(None);
        }
        let Some(row) = self
            .find(
                api,
                "DescribeCapacityReservations",
                "capacityReservationSet",
            )
            .await?
        else {
            return Ok(None);
        };
        let id = row.text("capacityReservationId")?;
        if !identifier(id, "cr-")
            || row.text("ownerId")? != self.intent.target.scope.provider_account.as_str()
            || row.text("instanceType")? != vm.machine
            || row.text("availabilityZone")? != vm.zone
            || row.text("instanceMatchCriteria")? != "targeted"
            || row.text("totalInstanceCount")? != "1"
        {
            return Err(Unknown);
        }
        match row.text("state")? {
            "cancelled" | "expired" | "failed" => Ok(None),
            "active" => Ok(Some(id.into())),
            _ => Err(Unknown),
        }
    }

    async fn ready_reservation(&self, api: &mut Api<'_>) -> Result<String> {
        // AWS can accept a reservation before it becomes active. Do not
        // launch until the tagged reservation is independently visible.
        for attempt in 0..5 {
            if attempt != 0 {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
            if let Ok(Some(id)) = self.reservation(api).await {
                return Ok(id);
            }
        }
        Err(Unknown)
    }

    async fn disk(&self, api: &mut Api<'_>) -> Result<Option<Element>> {
        let row = self.find(api, "DescribeVolumes", "volumeSet").await?;
        if let Some(d) = &row
            && (!identifier(d.text("volumeId")?, "vol-")
                || d.text("availabilityZone")? != self.vm()?.zone
                || d.text("encrypted")? != "true"
                || matches!(&self.spec, Spec::Host(h) if d.text("size")? != h.disk_gib.to_string()))
        {
            return Err(Unknown);
        }
        Ok(row)
    }

    async fn instance(&self, api: &mut Api<'_>) -> Result<Option<String>> {
        let Some(row) = self
            .find(api, "DescribeInstances", "reservationSet")
            .await?
        else {
            return Ok(None);
        };
        let vm = self.vm()?;
        let id = row.text("instanceId")?;
        if !identifier(id, "i-")
            || vm
                .instance_id
                .as_ref()
                .is_some_and(|expected| expected != id)
            || row.text("imageId")? != vm.ami
            || row.text("instanceType")? != vm.machine
            || row.child("placement")?.text("availabilityZone")? != vm.zone
        {
            return Err(Unknown);
        }
        match row.child("instanceState")?.text("name")? {
            "terminated" => return Ok(None),
            "running" => (),
            "stopped" if self.action == ProviderRelease => (),
            _ => return Err(Unknown),
        }
        let [nic] = row.child("networkInterfaceSet")?.rows("item")? else {
            return Err(Unknown);
        };
        let [group] = nic.child("groupSet")?.rows("item")? else {
            return Err(Unknown);
        };
        let [mapping] = row.child("blockDeviceMapping")?.rows("item")? else {
            return Err(Unknown);
        };
        let disk = self.disk(api).await?.ok_or(Unknown)?;
        let [attachment] = disk.child("attachmentSet")?.rows("item")? else {
            return Err(Unknown);
        };
        if row.text("architecture")?
            != if vm.capacity.is_some() {
                "x86_64"
            } else {
                "arm64"
            }
            || row.optional("ipAddress")?.is_some()
            || nic.optional("association")?.is_some()
            || nic
                .optional("ipv6AddressesSet")?
                .is_some_and(|s| !s.children.is_empty())
            || nic
                .child("privateIpAddressesSet")?
                .rows("item")?
                .iter()
                .any(|ip| !matches!(ip.optional("association"), Ok(None)))
            || nic.text("subnetId")? != self.intent.subnet
            || group.text("groupId")? != self.intent.security_group
            || row
                .optional("cpuOptions")?
                .map(|c| c.maybe("nestedVirtualization"))
                .transpose()?
                .flatten()
                .is_some_and(|s| s != "disabled")
            || mapping.child("ebs")?.text("volumeId")? != disk.text("volumeId")?
            || disk.text("status")? != "in-use"
            || attachment.text("instanceId")? != id
            || attachment
                .maybe("instanceOwnerId")?
                .is_some_and(|v| v != self.intent.target.scope.provider_account.as_str())
            || row.maybe("capacityReservationId")? != self.reservation(api).await?.as_deref()
            || (vm.capacity.is_some() && row.maybe("capacityReservationId")?.is_none())
        {
            return Err(Unknown);
        }
        let data = api
            .ec2(
                "DescribeInstanceAttribute",
                &[
                    ("InstanceId".into(), id.into()),
                    ("Attribute".into(), "userData".into()),
                ],
            )
            .await?;
        if data.text("instanceId")? != id
            || data.child("userData")?.text("value")? != self.user_data()?
        {
            return Err(Unknown);
        }
        Ok(Some(id.into()))
    }

    pub(super) async fn write_vm(&mut self, api: &mut Api<'_>) -> Result<()> {
        if self.action == ProviderRelease {
            let instance = self.instance(api).await?;
            self.recovery = Recovery::Cleanup;
            if let Some(id) = instance {
                api.ec2("TerminateInstances", &[("InstanceId.1".into(), id)])
                    .await?;
            }
            return Ok(());
        }
        let vm = self.vm()?;
        let mut launch = vec![
            ("ClientToken".into(), self.owner.external.to_hex()),
            ("MinCount".into(), "1".into()),
            ("MaxCount".into(), "1".into()),
            ("ImageId".into(), vm.ami.clone()),
            ("InstanceType".into(), vm.machine.clone()),
            ("Placement.AvailabilityZone".into(), vm.zone.clone()),
            ("NetworkInterface.1.DeviceIndex".into(), "0".into()),
            (
                "NetworkInterface.1.AssociatePublicIpAddress".into(),
                "false".into(),
            ),
            (
                "NetworkInterface.1.SubnetId".into(),
                self.intent.subnet.clone(),
            ),
            (
                "NetworkInterface.1.SecurityGroupId.1".into(),
                self.intent.security_group.clone(),
            ),
            ("MetadataOptions.HttpTokens".into(), "required".into()),
            ("BlockDeviceMapping.1.DeviceName".into(), "/dev/xvda".into()),
            ("BlockDeviceMapping.1.Ebs.Encrypted".into(), "true".into()),
            (
                "BlockDeviceMapping.1.Ebs.DeleteOnTermination".into(),
                "false".into(),
            ),
            ("UserData".into(), self.user_data()?),
        ];
        if let Spec::Host(h) = &self.spec {
            launch.push((
                "BlockDeviceMapping.1.Ebs.VolumeSize".into(),
                h.disk_gib.to_string(),
            ));
            launch.push((
                "CapacityReservationSpecification.CapacityReservationPreference".into(),
                "none".into(),
            ));
        }
        self.launch_tags(&mut launch, &["instance", "volume"])?;
        if vm.capacity.is_some() {
            let mut reservation = vec![
                ("ClientToken".into(), self.owner.external.to_hex()),
                ("InstanceType".into(), vm.machine.clone()),
                ("AvailabilityZone".into(), vm.zone.clone()),
                ("InstancePlatform".into(), "Linux/UNIX".into()),
                ("InstanceCount".into(), "1".into()),
                ("InstanceMatchCriteria".into(), "targeted".into()),
            ];
            self.launch_tags(&mut reservation, &["capacity-reservation"])?;
            self.recovery = Recovery::PrerequisiteOnly;
            api.ec2("CreateCapacityReservation", &reservation).await?;
            let id = self.ready_reservation(api).await?;
            launch.push((
                "CapacityReservationSpecification.CapacityReservationTarget.CapacityReservationId"
                    .into(),
                id,
            ));
            self.recovery = Recovery::Observe;
        }
        api.ec2("RunInstances", &launch).await?;
        Ok(())
    }

    pub(super) async fn observe_vm(&mut self, api: &mut Api<'_>) -> Result<Observation> {
        if self.instance(api).await?.is_some() {
            return if self.action != ProviderRelease && self.recovery == Recovery::Observe {
                Ok(self.receipt())
            } else {
                Err(Unknown)
            };
        }
        if self.action != ProviderRelease && self.recovery == Recovery::Observe {
            return Err(Unknown);
        }
        if let Some(d) = self.disk(api).await? {
            if self.recovery == Recovery::Cleanup
                && d.text("status")? == "available"
                && d.child("attachmentSet")?.rows("item")?.is_empty()
            {
                api.ec2(
                    "DeleteVolume",
                    &[("VolumeId".into(), d.text("volumeId")?.into())],
                )
                .await?;
            }
            return Ok(Observation::ResidualDisk);
        }
        if let Some(id) = self.reservation(api).await? {
            if matches!(
                self.recovery,
                Recovery::Cleanup | Recovery::PrerequisiteOnly
            ) {
                self.recovery = Recovery::Cleanup;
                api.ec2(
                    "CancelCapacityReservation",
                    &[("CapacityReservationId".into(), id)],
                )
                .await?;
            }
            return Ok(Observation::ResidualReservation);
        }
        if self.recovery == Recovery::PrerequisiteOnly {
            return Err(Unknown);
        }
        Ok(Observation::Absent)
    }
}
