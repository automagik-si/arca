use super::{
    CANARY, HeaderMap, IntoResponse, Json, Method, Response, StatusCode, Uri, Value, json,
};

#[derive(Default)]
pub struct Cloud {
    pub enabled: bool,
    pub leaked: bool,
    pub calls: Vec<(String, Value)>,
    pub function: Value,
    pub task: Value,
    pub service: Value,
    pub instance: Value,
    pub disk: Value,
    pub reservation: Value,
}

impl Cloud {
    pub fn respond(
        &mut self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        raw: &str,
        fault: &str,
    ) -> Response {
        let mut input = Value::Null;
        let op = if uri.path() != "/" {
            if !raw.is_empty() {
                input = serde_json::from_str(raw).unwrap();
            }
            match method.as_str() {
                "POST" if uri.path() == "/2015-03-31/functions" => "CreateFunction",
                "POST" if uri.path().starts_with("/2017-03-31/tags/") => "TagFunction",
                "GET" => "GetFunction",
                "DELETE" => "DeleteFunction",
                "PUT" if uri.path().ends_with("/configuration") => "UpdateFunctionConfiguration",
                "PUT" if uri.path().ends_with("/code") => "UpdateFunctionCode",
                "PUT" if uri.path().ends_with("/concurrency") => "PutFunctionConcurrency",
                _ => return StatusCode::BAD_REQUEST.into_response(),
            }
            .to_string()
        } else if let Some(target) = headers.get("x-amz-target") {
            input = serde_json::from_str(raw).unwrap();
            target
                .to_str()
                .unwrap()
                .strip_prefix("AmazonEC2ContainerServiceV20141113.")
                .unwrap()
                .to_string()
        } else {
            let mut url = reqwest::Url::parse("http://127.0.0.1/").unwrap();
            url.set_query(Some(raw));
            for (k, v) in url.query_pairs() {
                input[k.as_ref()] = json!(v);
            }
            input["Action"].as_str().unwrap().to_string()
        };
        self.calls.push((op.clone(), input.clone()));
        if fault == "unavailable" {
            return (StatusCode::SERVICE_UNAVAILABLE, CANARY).into_response();
        }
        let result = match op.as_str() {
            "CreateFunction" if fault == "capacity-header" => (
                StatusCode::TOO_MANY_REQUESTS,
                [("x-amzn-errortype", "lambda#CapacityLimitExceeded:coral")],
                Json(json!({"Message":"retry later"})),
            )
                .into_response(),
            "CreateFunction" if fault == "capacity-message" => (
                StatusCode::SERVICE_UNAVAILABLE,
                [("x-amzn-errortype", "ServiceException:coral")],
                Json(json!({"Message":"Insufficient capacity"})),
            )
                .into_response(),
            "CreateFunction" if fault == "capacity-body" => (
                StatusCode::BAD_REQUEST,
                Json(json!({"__type":"lambda#InsufficientCapacity:coral"})),
            )
                .into_response(),
            "CreateFunction" => {
                self.function = json!({"Configuration":input,"Code":{"ResolvedImageUri":input["Code"]["ImageUri"],"Error":null},"Tags":input["Tags"],"TagsError":null});
                let cfg = &mut self.function["Configuration"];
                cfg["FunctionArn"] = json!(format!(
                    "arn:aws:lambda:us-east-1:111122223333:function:{}",
                    input["FunctionName"].as_str().unwrap()
                ));
                cfg["State"] = json!("Active");
                cfg["LastUpdateStatus"] = json!("Successful");
                cfg["RevisionId"] = json!("first");
                (StatusCode::CREATED, Json(json!({}))).into_response()
            }
            "GetFunction" if self.function.is_null() => {
                let code = match fault {
                    "coral" => {
                        "ResourceNotFoundException:http://internal.amazon.com/coral/model/#com.amazonaws.awslambda"
                    }
                    "namespace" => "com.amazonaws.awslambda#ResourceNotFoundException:",
                    "other" => "OtherException:coral#ResourceNotFoundException",
                    "no-header" => return StatusCode::NOT_FOUND.into_response(),
                    _ => "ResourceNotFoundException",
                };
                (StatusCode::NOT_FOUND, [("x-amzn-errortype", code)]).into_response()
            }
            "GetFunction" => Json(self.function.clone()).into_response(),
            "PutFunctionConcurrency" => {
                self.function["Concurrency"] = input;
                Json(json!({})).into_response()
            }
            "UpdateFunctionConfiguration" => {
                let cfg = &mut self.function["Configuration"];
                assert_eq!(input["RevisionId"], cfg["RevisionId"]);
                cfg["Timeout"] = input["Timeout"].clone();
                cfg["RevisionId"] = json!("configured");
                Json(json!({})).into_response()
            }
            "UpdateFunctionCode" => {
                self.function["Code"]["ResolvedImageUri"] = input["ImageUri"].clone();
                Json(json!({})).into_response()
            }
            "TagFunction" => {
                self.function["Tags"] = input["Tags"].clone();
                StatusCode::NO_CONTENT.into_response()
            }
            "DeleteFunction" => {
                self.function = Value::Null;
                StatusCode::NO_CONTENT.into_response()
            }
            "RegisterTaskDefinition" => {
                let arn = format!(
                    "arn:aws:ecs:us-east-1:111122223333:task-definition/{}:1",
                    input["family"].as_str().unwrap()
                );
                self.task = json!({"taskDefinition":input,"tags":input["tags"]});
                self.task["taskDefinition"]["taskDefinitionArn"] = json!(arn);
                self.task["taskDefinition"]["status"] = json!("ACTIVE");
                Json(self.task.clone()).into_response()
            }
            "ListTaskDefinitions" => {
                let arns = if self.task.is_null() {
                    json!([])
                } else {
                    json!([self.task["taskDefinition"]["taskDefinitionArn"]])
                };
                Json(json!({"taskDefinitionArns":arns,"nextToken":null})).into_response()
            }
            "DescribeTaskDefinition" => Json(self.task.clone()).into_response(),
            "DeregisterTaskDefinition" => {
                self.task = Value::Null;
                Json(json!({})).into_response()
            }
            "CreateService" => {
                let token = input["clientToken"].as_str().unwrap();
                assert!((1..=36).contains(&token.len()));
                assert!(token.bytes().all(|b| (33..=126).contains(&b)));
                let arn = format!(
                    "arn:aws:ecs:us-east-1:111122223333:service/default/{}",
                    input["serviceName"].as_str().unwrap()
                );
                self.service = input;
                self.service["serviceArn"] = json!(arn);
                self.service["status"] = json!("ACTIVE");
                Json(json!({"service":self.service})).into_response()
            }
            "DescribeServices" if self.service.is_null() => Json(
                json!({"services":[],"failures":[{"arn":input["services"][0],"reason":"MISSING"}]}),
            )
            .into_response(),
            "DescribeServices" => {
                Json(json!({"services":[self.service],"failures":[]})).into_response()
            }
            "UpdateService" => {
                self.service["desiredCount"] = input["desiredCount"].clone();
                Json(json!({})).into_response()
            }
            "TagResource" => {
                if input["resourceArn"] == self.service["serviceArn"] {
                    self.service["tags"] = input["tags"].clone()
                } else if input["resourceArn"] == self.task["taskDefinition"]["taskDefinitionArn"] {
                    self.task["tags"] = input["tags"].clone()
                }
                Json(json!({})).into_response()
            }
            "DeleteService" => {
                self.service = Value::Null;
                Json(json!({})).into_response()
            }
            _ => self.ec2(&op, input, fault),
        };
        if fault == "timeout"
            && matches!(
                op.as_str(),
                "RunInstances"
                    | "CreateFunction"
                    | "CreateService"
                    | "UpdateService"
                    | "UpdateFunctionCode"
            )
        {
            return StatusCode::IM_A_TEAPOT.into_response();
        }
        result
    }

    fn ec2(&mut self, op: &str, input: Value, fault: &str) -> Response {
        let mut body = String::new();
        match op{
            "CreateCapacityReservation"=>self.reservation=input,
            "RunInstances" if matches!(fault,"InsufficientInstanceCapacity"|"InsufficientCapacity"|"CapacityLimitExceeded")=>{
                return (StatusCode::SERVICE_UNAVAILABLE,format!("<Response><Errors><Error><Code>{fault}</Code><Message>{CANARY}</Message></Error></Errors></Response>")).into_response()
            }
            "RunInstances"=>{self.instance=input.clone();self.disk=input;}
            "DescribeInstanceAttribute"=>{
                let data=if fault=="image"{CANARY}else{self.instance["UserData"].as_str().unwrap()};
                body=format!("<instanceId>i-12345678</instanceId><userData><value>{data}</value></userData>");
            }
            "DescribeInstances"=>{
                let mut rows=String::new();
                if !self.instance.is_null(){
                    let vm=&self.instance;
                    let machine=vm["InstanceType"].as_str().unwrap();
                    let (arch,cap)=if machine.starts_with('g'){("x86_64","<capacityReservationId>cr-12345678</capacityReservationId>")}else{("arm64","")};
                    let extra=if fault=="public"{"<association><publicIp>127.0.0.1</publicIp></association>"}else{""};
                    rows=format!("<item><ownerId>111122223333</ownerId><instancesSet><item>
                        <instanceId>i-12345678</instanceId><instanceType>{machine}</instanceType><architecture>{arch}</architecture>
                        <imageId>ami-12345678</imageId><instanceState><name>running</name></instanceState>
                        <placement><availabilityZone>us-east-1a</availabilityZone></placement>
                        <networkInterfaceSet><item><subnetId>subnet-12345678</subnetId>{extra}<privateIpAddressesSet><item/></privateIpAddressesSet>
                        <groupSet><item><groupId>sg-12345678</groupId></item></groupSet></item></networkInterfaceSet>
                        <blockDeviceMapping><item><ebs><volumeId>vol-12345678</volumeId></ebs></item></blockDeviceMapping>
                        {cap}{}</item></instancesSet></item>",tags(vm,1,fault));
                }
                body=format!("<reservationSet>{rows}</reservationSet>");
            }
            "DescribeVolumes"=>{
                let mut rows=String::new();
                if !self.disk.is_null(){
                    let (state,attached)=if self.instance.is_null(){("available","")}else{("in-use","<item><instanceId>i-12345678</instanceId></item>")};
                    let size=self.disk["BlockDeviceMapping.1.Ebs.VolumeSize"].as_str().unwrap_or("8");
                    rows=format!("<item><volumeId>vol-12345678</volumeId><size>{size}</size><availabilityZone>us-east-1a</availabilityZone>
                        <encrypted>true</encrypted><status>{state}</status><attachmentSet>{attached}</attachmentSet>{}</item>",tags(&self.disk,2,fault));
                }
                body=format!("<volumeSet>{rows}</volumeSet>");
            }
            "DescribeCapacityReservations"=>{
                let mut rows=String::new();
                if !self.reservation.is_null(){
                    rows=format!("<item><capacityReservationId>cr-12345678</capacityReservationId><ownerId>111122223333</ownerId>
                    <instanceType>{}</instanceType><availabilityZone>us-east-1a</availabilityZone><instanceMatchCriteria>targeted</instanceMatchCriteria>
                    <totalInstanceCount>1</totalInstanceCount><state>active</state>{}</item>",
                    self.reservation["InstanceType"].as_str().unwrap(),tags(&self.reservation,1,fault));
                }
                body=format!("<capacityReservationSet>{rows}</capacityReservationSet>");
            }
            "TerminateInstances"=>self.instance=Value::Null,
            "DeleteVolume"=>if fault!="linger"{self.disk=Value::Null},
            "CancelCapacityReservation"=>if fault!="linger"{self.reservation=Value::Null},
            _=>return StatusCode::BAD_REQUEST.into_response(),
        }
        if fault == "partial" && op.starts_with("Describe") {
            body.push_str("<nextToken>more</nextToken>")
        }
        format!("<{op}Response>{body}</{op}Response>").into_response()
    }
}

fn tags(row: &Value, index: u32, fault: &str) -> String {
    let prefix = if row["Action"] == "CreateCapacityReservation" {
        "TagSpecifications"
    } else {
        "TagSpecification"
    };
    let mut xml = String::from("<tagSet>");
    for n in 1..=4 {
        let k = row[format!("{prefix}.{index}.Tag.{n}.Key")]
            .as_str()
            .unwrap();
        let v = if k == fault {
            CANARY
        } else {
            row[format!("{prefix}.{index}.Tag.{n}.Value")]
                .as_str()
                .unwrap()
        };
        xml.push_str(&format!("<item><key>{k}</key><value>{v}</value></item>"));
    }
    format!("{xml}</tagSet>")
}
