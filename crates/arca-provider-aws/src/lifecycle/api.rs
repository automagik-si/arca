use crate::{
    aws::{Export, bounded, form},
    xml::{self, Element},
};
use reqwest::Method;
use serde_json::Value;

pub(super) enum Fault {
    Unknown,
    Stock,
}
use Fault::*;
pub(super) type Result<T> = std::result::Result<T, Fault>;

impl From<crate::Failure> for Fault {
    fn from(_: crate::Failure) -> Self {
        Unknown
    }
}

pub(super) struct Api<'a> {
    pub export: Export<'a>,
    pub role: &'a str,
}

fn error_code(raw: &str) -> &str {
    raw.split(':')
        .next()
        .unwrap_or(raw)
        .rsplit('#')
        .next()
        .unwrap_or(raw)
        .trim_ascii()
}

fn error_header(response: &reqwest::Response) -> Option<String> {
    response
        .headers()
        .get("x-amzn-errortype")?
        .to_str()
        .ok()
        .map(str::to_owned)
}

fn capacity(status: u16, header: Option<&str>, bytes: &[u8]) -> bool {
    let code = |v: &str| {
        matches!(
            error_code(v),
            "InsufficientInstanceCapacity" | "InsufficientCapacity" | "CapacityLimitExceeded"
        )
    };
    if header.is_some_and(code) {
        return true;
    }
    let message = |v: &str| {
        matches!(status, 409 | 503)
            && (v.to_ascii_lowercase().contains("insufficient capacity")
                || v.split_whitespace().any(code))
    };
    if let Ok(doc) = xml::parse(bytes, "Response") {
        return doc
            .child("Errors")
            .and_then(|e| e.child("Error"))
            .is_ok_and(|e| e.text("Code").is_ok_and(code) || e.text("Message").is_ok_and(message));
    }
    if let Ok(v) = serde_json::from_slice::<Value>(bytes) {
        return ["code", "Code", "__type"]
            .iter()
            .any(|k| v[k].as_str().is_some_and(code))
            || ["message", "Message"]
                .iter()
                .any(|k| v[k].as_str().is_some_and(message));
    }
    false
}

impl Api<'_> {
    pub async fn ec2(&mut self, action: &str, params: &[(String, String)]) -> Result<Element> {
        let mut pairs = vec![("Action", action), ("Version", "2016-11-15")];
        pairs.extend(params.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        let response = self
            .export
            .signed("ec2", Method::POST, "/", None, form(&pairs))
            .await?;
        let status = response.status();
        let bytes = bounded(response, 2 << 20).await?;
        if !status.is_success() {
            return Err(
                if matches!(action, "RunInstances" | "CreateCapacityReservation")
                    && capacity(status.as_u16(), None, &bytes)
                {
                    Stock
                } else {
                    Unknown
                },
            );
        }
        Ok(xml::parse(&bytes, &format!("{action}Response"))?)
    }

    pub async fn ecs(&mut self, op: &str, body: Value) -> Result<Value> {
        let target = format!("AmazonEC2ContainerServiceV20141113.{op}");
        let response = self
            .export
            .signed("ecs", Method::POST, "/", Some(&target), body.to_string())
            .await?;
        let status = response.status();
        let header = error_header(&response);
        let bytes = bounded(response, 2 << 20).await?;
        if !status.is_success() {
            return Err(
                if matches!(
                    op,
                    "CreateService" | "UpdateService" | "RegisterTaskDefinition"
                ) && capacity(status.as_u16(), header.as_deref(), &bytes)
                {
                    Stock
                } else {
                    Unknown
                },
            );
        }
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| Unknown)?;
        if !value.is_object()
            || value.get("__type").is_some()
            || value.get("nextToken").is_some_and(|v| !v.is_null())
        {
            return Err(Unknown);
        }
        Ok(value)
    }

    pub async fn lambda(
        &mut self,
        method: Method,
        path: &str,
        body: Value,
    ) -> Result<Option<Value>> {
        let data = if body.is_null() {
            String::new()
        } else {
            body.to_string()
        };
        let response = self
            .export
            .signed("lambda", method.clone(), path, None, data)
            .await?;
        let status = response.status();
        let header = error_header(&response);
        let missing =
            status == 404 && header.as_deref().map(error_code) == Some("ResourceNotFoundException");
        let bytes = bounded(response, 2 << 20).await?;
        if method == Method::GET && missing {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(
                if method != Method::GET
                    && method != Method::DELETE
                    && capacity(status.as_u16(), header.as_deref(), &bytes)
                {
                    Stock
                } else {
                    Unknown
                },
            );
        }
        if bytes.is_empty() && method != Method::GET {
            return Ok(Some(Value::Null));
        }
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| Unknown)?;
        if !value.is_object() || value.get("Error").is_some() {
            return Err(Unknown);
        }
        Ok(Some(value))
    }
}
