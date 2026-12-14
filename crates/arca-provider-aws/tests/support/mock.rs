use axum::{
    Json, Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

#[path = "native.rs"]
mod native;

pub const CANARY: &str = "redaction-probe";

#[derive(Default)]
pub struct Mock {
    pub native: native::Cloud,
    pub requests: usize,
    pub jwk: Value,
    pub jwt: String,
    pub fault: &'static str,
    pub exchanges: usize,
    pub reads: usize,
    pub cached: usize,
    pub signed: usize,
    pub version: usize,
}

pub type Server = Arc<Mutex<Mock>>;

pub async fn start() -> (Server, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Server::default();
    let router = Router::new().fallback(handle).with_state(state.clone());
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (state, addr.to_string())
}

pub fn issue(server: &Server, kid: &str, alg: &str, claims: Value, publish: bool) -> String {
    let mut bytes = [0u8; 32];
    let random = SystemRandom::new();
    let key = loop {
        random.fill(&mut bytes).unwrap();
        if let Ok(k) = SigningKey::from_slice(&bytes) {
            break k;
        }
    };
    let point = key.verifying_key().to_encoded_point(false);
    let header = json!({"kid":kid,"alg":alg,"typ":"JWT"});
    let encode = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let message = format!("{}.{}", encode(header), encode(claims));
    let sig: Signature = key.sign(message.as_bytes());
    let jwt = format!("{message}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));
    let mut state = server.lock().unwrap();
    if publish {
        state.version += 1;
        state.jwk = json!({"kid":kid,"alg":"ES256","kty":"EC","crv":"P-256","use":"sig",
            "x":URL_SAFE_NO_PAD.encode(point.x().unwrap()),"y":URL_SAFE_NO_PAD.encode(point.y().unwrap())});
    }
    state.jwt = jwt.clone();
    jwt
}

pub fn issue_with_iam_markers(server: &Server) -> String {
    use p256::ecdsa::VerifyingKey;

    let mut server = server.lock().unwrap();
    let (message, signature) = server.jwt.rsplit_once('.').unwrap();
    // Keep the valid R coordinate, choose S with both markers at a base64
    // boundary, then recover the matching test public key for this message.
    let mut bytes = URL_SAFE_NO_PAD.decode(signature).unwrap();
    bytes[32] = 1;
    bytes[33..39].copy_from_slice(&URL_SAFE_NO_PAD.decode("AKIAASIA").unwrap());
    let sig = Signature::from_slice(&bytes).unwrap();
    let key =
        VerifyingKey::recover_from_msg(message.as_bytes(), &sig, 0u8.try_into().unwrap()).unwrap();
    let point = key.to_encoded_point(false);
    let jwt = format!("{message}.{}", URL_SAFE_NO_PAD.encode(bytes));
    server.jwk["x"] = json!(URL_SAFE_NO_PAD.encode(point.x().unwrap()));
    server.jwk["y"] = json!(URL_SAFE_NO_PAD.encode(point.y().unwrap()));
    server.jwt = jwt;
    server.jwt.clone()
}

pub fn issue_rsa(server: &Server, claims: Value) -> String {
    use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
    use rsa::{RsaPrivateKey, pkcs8::EncodePrivateKey, rand_core::OsRng, traits::PublicKeyParts};

    let key = RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let signer = RsaKeyPair::from_pkcs8(key.to_pkcs8_der().unwrap().as_bytes()).unwrap();
    let encode = |value: Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let message = format!(
        "{}.{}",
        encode(json!({"kid":"rsa","alg":"RS256"})),
        encode(claims)
    );
    let mut signature = vec![0; key.size()];
    signer
        .sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            message.as_bytes(),
            &mut signature,
        )
        .unwrap();
    let mut state = server.lock().unwrap();
    state.version += 1;
    state.jwk = json!({"kid":"rsa","alg":"RS256","kty":"RSA","use":"sig",
        "n":URL_SAFE_NO_PAD.encode(key.n().to_bytes_be()), "e":URL_SAFE_NO_PAD.encode(key.e().to_bytes_be())});
    state.jwt = format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature));
    state.jwt.clone()
}

// Reconstruct the canonical request from what actually arrived on the wire.
fn verified(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
    service: &str,
) -> Option<()> {
    use ring::hmac::{self, HMAC_SHA256, Key};
    use sha2::{Digest, Sha256};
    let get = |name: &str| headers.get(name)?.to_str().ok();
    let time = get("x-amz-date")?;
    if !time.is_ascii() || time.len() != 16 {
        return None;
    }
    let iso = format!(
        "{}-{}-{}T{}:{}:{}Z",
        &time[..4],
        &time[4..6],
        &time[6..8],
        &time[9..11],
        &time[11..13],
        &time[13..15]
    );
    if arca_kernel::desired::instant_ms(&iso)?.abs_diff(super::now()) > 60000
        || !time.ends_with('Z')
        || &time[8..9] != "T"
        || get("x-amz-security-token")? != format!("session-{CANARY}")
    {
        return None;
    }
    let mut signed =
        "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token".to_string();
    if service == "ecs" {
        signed.push_str(";x-amz-target");
    }
    let mut fields = String::new();
    for name in signed.split(';') {
        fields.push_str(&format!("{name}:{}\n", get(name)?));
    }
    let payload = hex::encode(Sha256::digest(body));
    if get("x-amz-content-sha256")? != payload {
        return None;
    }
    let path = uri.path().replace(':', "%3A");
    let canonical = format!("{method}\n{path}\n\n{fields}\n{signed}\n{payload}");
    let scope = format!("{}/us-east-1/{service}/aws4_request", &time[..8]);
    let input = format!(
        "AWS4-HMAC-SHA256\n{time}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical))
    );
    let mut key = Key::new(HMAC_SHA256, format!("AWS4secret-{CANARY}").as_bytes());
    for component in scope.split('/') {
        key = Key::new(HMAC_SHA256, hmac::sign(&key, component.as_bytes()).as_ref());
    }
    let prefix = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature=",
        access()
    );
    let sig = hex::decode(get("authorization")?.strip_prefix(&prefix)?).ok()?;
    hmac::verify(&key, input.as_bytes(), &sig).ok()
}

fn access() -> String {
    format!("ASIA{}", "X".repeat(16))
}

async fn handle(
    State(server): State<Server>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let response = reply(server, method, uri, headers, body);
    if response.status() == StatusCode::IM_A_TEAPOT {
        return std::future::pending().await;
    }
    response
}

fn reply(server: Server, method: Method, uri: Uri, headers: HeaderMap, body: Bytes) -> Response {
    let mut s = server.lock().unwrap();
    s.requests += 1;
    let denied = || (StatusCode::FORBIDDEN, CANARY).into_response();
    let fault = s.fault;
    if method == Method::GET && !headers.contains_key("authorization") {
        if uri.path() == "/oidc" {
            return s.jwt.clone().into_response();
        }
        if uri.path() != "/jwks" {
            return denied();
        }
        let tag = format!("\"{}\"", s.version);
        if headers
            .get("if-none-match")
            .is_some_and(|v| v == tag.as_str())
        {
            s.cached += 1;
            return StatusCode::NOT_MODIFIED.into_response();
        }
        let keys = match fault {
            "duplicate" => json!([s.jwk, s.jwk]),
            "revoked" => json!([]),
            _ => json!([s.jwk]),
        };
        return ([("etag", tag)], Json(json!({"keys":keys}))).into_response();
    }
    if !s.native.enabled && (method != Method::POST || uri != "/") {
        return denied();
    }
    let Ok(raw) = std::str::from_utf8(&body) else {
        return denied();
    };
    let params: std::collections::BTreeMap<_, _> =
        raw.split('&').filter_map(|p| p.split_once('=')).collect();
    let action = params.get("Action").copied().unwrap_or_default();
    if action == "AssumeRoleWithWebIdentity" {
        s.exchanges += 1;
        let session = if s.native.enabled {
            "arca-lifecycle"
        } else {
            "arca-inventory"
        };
        if headers.contains_key("authorization")
            || fault == "sts"
            || params.get("Version") != Some(&"2011-06-15")
            || params.get("RoleArn") != Some(&"arn%3Aaws%3Aiam%3A%3A111122223333%3Arole%2Freader")
            || params.get("RoleSessionName") != Some(&session)
            || params.get("WebIdentityToken") != Some(&s.jwt.as_str())
        {
            return denied();
        }
        let expires = if fault == "expired" {
            "2000-01-01T00:00:00Z"
        } else {
            "2099-01-01T00:00:00Z"
        };
        let extra = if fault == "ambiguous" {
            "<SessionToken>other</SessionToken>"
        } else {
            ""
        };
        return format!("<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult>
            <Credentials><AccessKeyId>{}</AccessKeyId><SecretAccessKey>secret-{CANARY}</SecretAccessKey>
            <SessionToken>session-{CANARY}</SessionToken>{extra}<Expiration>{expires}</Expiration></Credentials>
            </AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>",access()).into_response();
    }
    s.reads += 1;
    let service = match action {
        "DescribeDBInstances" => "rds",
        "DescribeLoadBalancers" => "elasticloadbalancing",
        "" if uri.path() != "/" => "lambda",
        "" => "ecs",
        _ => "ec2",
    };
    if verified(&method, &uri, &headers, &body, service).is_none() {
        return denied();
    }
    s.signed += 1;
    if fault == "deny" {
        return denied();
    }
    if s.native.enabled {
        if raw.contains(CANARY)
            || raw.contains(&s.jwt)
            || headers.iter().any(|(name, value)| {
                let text = value.to_str().unwrap();
                text.contains(&s.jwt) || (name != "x-amz-security-token" && text.contains(CANARY))
            })
        {
            s.native.leaked = true;
        }
        return s.native.respond(&method, &uri, &headers, raw, fault);
    }
    if service == "ecs" {
        let Some(op) = headers
            .get("x-amz-target")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("AmazonEC2ContainerServiceV20141113."))
        else {
            return denied();
        };
        let Ok(data) = serde_json::from_slice::<Value>(&body) else {
            return denied();
        };
        return ecs(op, &data, fault);
    }
    let token = params
        .get(if service == "ec2" {
            "NextToken"
        } else {
            "Marker"
        })
        .copied();
    if token.is_some_and(|t| t != "page%2B2%3D")
        && !matches!(fault, "limit" | "scan-pages" | "scan-size")
    {
        return denied();
    }
    query(action, token, fault).into_response()
}

fn ecs(op: &str, input: &Value, fault: &str) -> Response {
    let prefix = "arn:aws:ecs:us-east-1:111122223333";
    let cluster = format!("{prefix}:cluster/blue");
    let service = format!("{prefix}:service/blue/app");
    let task = format!("{prefix}:task/blue/one");
    let definition = format!("{prefix}:task-definition/web:1");
    let (field, arn) = match op {
        "ListClusters" => ("clusterArns", cluster),
        "ListServices" => ("serviceArns", service),
        "ListTasks" => ("taskArns", task),
        "DescribeServices" => {
            if fault == "failures" {
                return Json(json!({"services":[],"failures":[{"reason":CANARY}]})).into_response();
            }
            if fault == "lost" {
                return Json(json!({"services":[]})).into_response();
            }
            if input["services"] != json!([service]) {
                return StatusCode::BAD_REQUEST.into_response();
            }
            return Json(json!({"services":[{"clusterArn":cluster,"serviceArn":service,"serviceName":"app",
                "capacityProviderStrategy":[{"capacityProvider":"FARGATE_SPOT","weight":1}],"taskDefinition":definition,
                "desiredCount":2,"runningCount":1,"networkConfiguration":{"awsvpcConfiguration":{
                    "subnets":["subnet-a"],"securityGroups":["sg-a"],"assignPublicIp":"DISABLED"}},
                "tags":[{"key":"arca:rds","value":"shared"}]}],"failures":[]})).into_response();
        }
        "DescribeTasks" => {
            if input["tasks"] != json!([task]) {
                return StatusCode::BAD_REQUEST.into_response();
            }
            return Json(
                json!({"tasks":[{"clusterArn":cluster,"taskArn":task,"taskDefinitionArn":definition,
                "group":"service:app","launchType":"FARGATE","capacityProviderName":"FARGATE_SPOT",
                "lastStatus":"RUNNING","attachments":[{"type":"ElasticNetworkInterface",
                    "details":[{"name":"subnetId","value":"subnet-a"}]}]}],"failures":[]}),
            )
            .into_response();
        }
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    if fault == "duplicate-json" {
        return r#"{"clusterArns":["lost"],"clusterArns":[]}"#.into_response();
    }
    if fault == "json" {
        return "{".into_response();
    }
    if fault == "missing-json" {
        return Json(json!({"nextToken":"more"})).into_response();
    }
    if fault == "cycle-json" {
        return Json(json!({(field):[],"nextToken":"again"})).into_response();
    }
    if fault == "foreign-ecs" {
        return Json(json!({(field):[arn.replace("111122223333","444455556666")]})).into_response();
    }
    if fault == "empty" || (fault == "empty-children" && op != "ListClusters") {
        return Json(json!({(field):[]})).into_response();
    }
    if input.get("nextToken").is_none() {
        return Json(json!({(field):[],"nextToken":"more"})).into_response();
    }
    Json(json!({(field):[arn],"nextToken":null})).into_response()
}

fn query(action: &str, token: Option<&str>, fault: &str) -> String {
    let extra_route = match fault {
        "blackhole" | "deleted-nat" => {
            "<item><natGatewayId>nat-old</natGatewayId><state>blackhole</state></item>"
        }
        "missing-nat" => "<item><natGatewayId>nat-old</natGatewayId><state>active</state></item>",
        _ => "",
    };
    let terminated = match fault {
        "terminated" | "attached-terminated" | "foreign-terminated" => {
            let owner = if fault == "foreign-terminated" {
                "<ownerId>foreign</ownerId>"
            } else {
                ""
            };
            format!(
                "<item><instanceId>i-old</instanceId>{owner}
                <instanceState><code>48</code><name>terminated</name></instanceState>
                <instanceType>t4g.large</instanceType>
                <placement><availabilityZone>us-east-1a</availabilityZone></placement></item>"
            )
        }
        _ => String::new(),
    };
    let extra_attachment = if fault == "attached-terminated" {
        "<item><instanceId>i-old</instanceId></item>"
    } else {
        ""
    };
    let (collection, rows) = match action {
        "DescribeSubnets" => ("subnetSet",["a", "b"].map(|z| format!("<item><subnetId>subnet-{z}</subnetId><vpcId>vpc-a</vpcId><availabilityZone>us-east-1{z}</availabilityZone></item>")).concat()),
        "DescribeNatGateways" => {
            let mut gateways = ["a", "b"].map(|z| format!("<item><natGatewayId>nat-{z}</natGatewayId><subnetId>subnet-{z}</subnetId><vpcId>vpc-a</vpcId><state>available</state></item>")).concat();
            if matches!(fault, "deleted-nat" | "missing-nat-subnet") {
                let state = if fault == "deleted-nat" { "deleted" } else { "available" };
                gateways.push_str(&format!("<item><natGatewayId>nat-old</natGatewayId>
                    <subnetId>subnet-old</subnetId><vpcId>vpc-a</vpcId><state>{state}</state></item>"));
            }
            ("natGatewaySet", gateways)
        }
        "DescribeRouteTables" => ("routeTableSet", format!("<item><routeTableId>rtb-a</routeTableId><vpcId>vpc-a</vpcId>
            <associationSet><item><subnetId>subnet-a</subnetId></item></associationSet>
            <routeSet><item><natGatewayId>nat-b</natGatewayId></item><item><gatewayId>igw-a</gatewayId></item>
            <item><vpcPeeringConnectionId>pcx-one</vpcPeeringConnectionId></item>{extra_route}</routeSet></item>")),
        "DescribeVolumes" => ("volumeSet", format!("<item><volumeId>vol-a</volumeId><availabilityZone>us-east-1a</availabilityZone>
            <volumeType>gp3</volumeType><size>90</size><encrypted>true</encrypted><attachmentSet>
            <item><instanceId>i-a</instanceId><instanceOwnerId>{}</instanceOwnerId></item>{extra_attachment}</attachmentSet></item>",
            if fault == "foreign" { "444455556666" } else { "111122223333" })),
        "DescribeInstances" => ("reservationSet", format!("<item><ownerId>111122223333</ownerId><instancesSet>{}</instancesSet></item>",
            [("a","t4g.large","disabled"),("b","c7g.metal","disabled"),("c","m8i.large","enabled")].map(|(id,machine,nested)|format!(
            "<item><instanceId>i-{id}</instanceId><placement><availabilityZone>us-east-1a</availabilityZone></placement>
            <instanceType>{machine}</instanceType><cpuOptions><nestedVirtualization>{nested}</nestedVirtualization></cpuOptions>
            <subnetId>subnet-a</subnetId><vpcId>vpc-a</vpcId><instanceState><name>running</name></instanceState>
            <blockDeviceMapping>{}</blockDeviceMapping></item>",
                if id=="a" && fault!="detached" { "<item><ebs><volumeId>vol-a</volumeId></ebs></item>" } else { "" })).concat() + &terminated)),
        "DescribeDBInstances" => ("DBInstances", format!("<DBInstance><DBInstanceIdentifier>shared</DBInstanceIdentifier>
            <DBInstanceArn>arn:aws:rds:us-east-1:111122223333:db:shared</DBInstanceArn>
            <Engine>postgres</Engine><EngineVersion>16</EngineVersion><DBInstanceClass>db.t4g.medium</DBInstanceClass>
            <MultiAZ>true</MultiAZ><AllocatedStorage>32</AllocatedStorage><DBName>app</DBName>
            <TagList><Tag><Key>arca:databases</Key><Value>{CANARY},app</Value></Tag></TagList>
            <DBSubnetGroup><VpcId>vpc-a</VpcId><DBSubnetGroupName>private</DBSubnetGroupName>
            <Subnets><Subnet><SubnetIdentifier>subnet-b</SubnetIdentifier></Subnet></Subnets></DBSubnetGroup></DBInstance>")),
        "DescribeLoadBalancers" => ("LoadBalancers", "<member><LoadBalancerArn>arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/web/example</LoadBalancerArn>
            <LoadBalancerName>web</LoadBalancerName><Type>application</Type><Scheme>internal</Scheme><VpcId>vpc-a</VpcId>
            <AvailabilityZones><member><ZoneName>us-east-1a</ZoneName><SubnetId>subnet-a</SubnetId></member></AvailabilityZones></member>".to_owned()),
        _ => return "<Error/>".into(),
    };
    let rows = match action {
        "DescribeLoadBalancers" if fault == "gateway" => rows
            .replace("/app/", "/gwy/")
            .replace("application", "gateway"),
        _ => rows,
    };
    let marker = match action {
        "DescribeDBInstances" => "Marker",
        "DescribeLoadBalancers" => "NextMarker",
        _ => "nextToken",
    };
    let mut inner = if fault == "empty" || token.is_none() {
        format!("<{collection}/>")
    } else {
        format!("<{collection}>{rows}</{collection}>")
    };
    if token.is_none() && fault != "empty" || fault == "repeat" {
        inner.push_str(&format!("<{marker}>page+2=</{marker}>"));
    }
    if matches!(fault, "scan-pages" | "scan-size") {
        let cursor = token.unwrap_or_default();
        if cursor.len() < 63 {
            inner = format!("<{collection}/><{marker}>{cursor}x</{marker}>");
        } else {
            inner = format!("<{collection}/>");
        }
        if fault == "scan-size" {
            inner.push_str(&" ".repeat(1 << 20));
        }
    }
    if action == "DescribeSubnets" {
        match fault{
            "access"=>return "<Response><Errors><Error><Code>AccessDenied</Code></Error></Errors></Response>".into(),
            "broken"=>return "<DescribeSubnetsResponse><subnetSet/>".into(),
            "missing"=>inner="<nextToken>page+2=</nextToken>".into(),
            "oversize"=>inner="x".repeat((2<<20)+1),
            "oversize-token"=>inner=format!("<subnetSet/><nextToken>{}</nextToken>","x".repeat(4097)),
            "limit"=>inner=format!("<subnetSet/><nextToken>{}x</nextToken>",token.unwrap_or_default()),
            "large" if token.is_some() => {
                let extra = (0..140).map(|i| format!(
                    "<item><subnetId>subnet-{i}</subnetId><vpcId>vpc-a</vpcId>
                     <availabilityZone>us-east-1a</availabilityZone></item>"
                )).collect::<String>();
                inner=inner.replace("</subnetSet>",&format!("{extra}</subnetSet>"));
            }
            _=>{}
        }
    }
    if marker != "nextToken" {
        inner = format!("<{action}Result>{inner}</{action}Result>");
    }
    format!("<{action}Response>{inner}</{action}Response>")
}
