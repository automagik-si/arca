//! The closed boundary of a tenant-bound token. Resolution precedes handlers, proposals and relays.

use serde_json::Value;

use crate::Verb;

/// A call would reach outside the token's tenant.
pub const OUTSIDE_TENANT: &str = "OutsideTokenTenant";

/// The reviewed verbs that accept a tenant. A new verb is refused until it is reviewed here too.
const TENANT_VERBS: [&str; 21] = [
    "service_create",
    "service_list",
    "service_status",
    "replica_signals",
    "service_logs",
    "service_remove",
    "service_update",
    "service_reconfigure",
    "service_connect",
    "service_disconnect",
    "service_secret_set",
    "service_labels_set",
    "snapshot_create",
    "snapshot_list",
    "snapshot_delete",
    "instance_start",
    "instance_stop",
    "instance_restart",
    "deploy_confirm",
    "deploy_rollback",
    "deploy_remove",
];

/// Whether this verb is offered to a tenant-bound token, before scope, tools and services further narrow it.
pub fn offered(verb: &Verb) -> bool {
    crate::verbs::PROVIDER_READS.contains(&verb.name)
        || TENANT_VERBS.contains(&verb.name)
        || matches!(
            verb.name,
            "arca_status"
                | "tenant_list"
                | "tenant_status"
                | "tenant_usage"
                | "action_propose"
                | "pool_status"
                | "cx_open"
                | "cx_close"
        )
}

/// Resolve the tenant without broadening a call. Returns a proposal's inner verb so the door can check its scope and
/// tools too. Defaults are injected before the public schema is checked; no schema is changed. Errors contain no name
/// supplied by a caller.
pub fn resolve(
    verb: &Verb,
    tenant: &str,
    args: &mut Value,
) -> Result<Option<&'static Verb>, &'static str> {
    if !crate::limits::tenant_id_ok(tenant) {
        return Err("the token names no valid tenant");
    }
    if args.get("node").is_some() {
        return Err("a tenant-bound token cannot call a linked node");
    }
    if !offered(verb) {
        return Err("this verb is not available to a tenant-bound token");
    }
    match verb.name {
        "action_propose" => {
            let action = args
                .get("action")
                .and_then(Value::as_str)
                .and_then(crate::verb)
                .ok_or("the proposal names no permitted action")?;
            if !action.writes || !TENANT_VERBS.contains(&action.name) {
                return Err("the proposed action is not available to a tenant-bound token");
            }
            let inner = args
                .get_mut("args")
                .ok_or("the proposal has no arguments")?;
            resolve(action, tenant, inner)?;
            Ok(Some(action))
        }
        "cx_open" => {
            if args
                .get("tenant_id")
                .is_some_and(|value| value.as_str() != Some(tenant))
            {
                return Err("the call names another tenant");
            }
            args.as_object_mut()
                .ok_or("the call has no arguments")?
                .insert("tenant_id".into(), tenant.into());
            Ok(None)
        }
        "arca_status" | "tenant_list" | "pool_status" | "cx_close" => Ok(None),
        "tenant_status" | "tenant_usage" => {
            match args.get("id") {
                Some(value) if value.as_str() != Some(tenant) => {
                    return Err("the call names another tenant");
                }
                Some(_) => {}
                None => {
                    args.as_object_mut()
                        .ok_or("the call has no arguments")?
                        .insert("id".into(), tenant.into());
                }
            }
            Ok(None)
        }
        _ => {
            match args.get("tenant") {
                Some(value) if value.as_str() != Some(tenant) => {
                    return Err("the call names another tenant");
                }
                Some(_) => {}
                None => {
                    args.as_object_mut()
                        .ok_or("the call has no arguments")?
                        .insert("tenant".into(), tenant.into());
                }
            }
            Ok(None)
        }
    }
}

/// Cut the tenant inventory before summaries, truncation or schema validation can expose a different tenant's row.
pub fn cut(verb: &Verb, tenant: &str, value: &mut Value) {
    if verb.name == "tenant_list"
        && let Some(rows) = value.get_mut("tenants").and_then(Value::as_array_mut)
    {
        rows.retain(|row| row.get("id").and_then(Value::as_str) == Some(tenant));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{conforms, verb, verbs};
    use serde_json::json;

    #[test]
    fn every_reviewed_tenant_verb_still_accepts_the_tenant_argument() {
        for name in TENANT_VERBS {
            let v = verb(name).unwrap();
            let schema = (v.params)();
            assert!(schema["properties"].get("tenant").is_some(), "{name}");
            assert!(conforms(&schema["properties"]["tenant"], &json!("abcdefgh")).is_ok());
        }
        assert_eq!(
            verbs().iter().filter(|v| offered(v)).count(),
            TENANT_VERBS.len() + crate::verbs::PROVIDER_READS.len() + 8
        );
    }

    #[test]
    fn cx_open_rejects_another_tenant_and_injects_the_bound_tenant() {
        let cx_open = verb("cx_open").unwrap();
        let mut foreign = json!({"tenant_id":"ijklmnop"});
        assert_eq!(
            resolve(cx_open, "abcdefgh", &mut foreign).unwrap_err(),
            "the call names another tenant"
        );
        let mut implicit = json!({});
        resolve(cx_open, "abcdefgh", &mut implicit).unwrap();
        assert_eq!(implicit["tenant_id"], "abcdefgh");
        resolve(cx_open, "abcdefgh", &mut implicit).unwrap();
    }

    #[test]
    fn tenant_labels_are_short_single_lines_without_outer_whitespace() {
        use crate::limits::tenant_label_ok;

        for label in [
            "automagik",
            "demo-app",
            "My Workspace 1",
            "X",
            &"é".repeat(63),
        ] {
            assert!(tenant_label_ok(label), "{label:?}");
        }
        for label in [
            "",
            " leading",
            "trailing ",
            "line1\nline2",
            "line1\u{2028}line2",
            "line1\u{2029}line2",
            "a\tb",
            "a\0b",
            "a\u{007f}b",
            "a\u{0085}b",
            "\u{2003}leading",
            &"é".repeat(64),
        ] {
            assert!(!tenant_label_ok(label), "{label:?}");
        }
    }

    #[test]
    fn tenant_label_schemas_distinguish_create_from_clear() {
        let create = (verb("tenant_create").unwrap().params)();
        let set = verb("tenant_label_set").unwrap();
        let relabel = (set.params)();
        assert!(!offered(set));
        assert!(conforms(&create, &json!({})).is_ok());
        assert!(conforms(&create, &json!({"label": "Demo"})).is_ok());
        assert!(conforms(&create, &json!({"label": null})).is_err());
        assert!(conforms(&relabel, &json!({"label": "Demo"})).is_err());
        let args = |label: Value| json!({"id": "abcdefgh", "label": label});
        assert!(conforms(&relabel, &json!({"id": "abcdefgh"})).is_err());
        assert!(conforms(&relabel, &args(json!("Demo"))).is_ok());
        assert!(conforms(&relabel, &args(Value::Null)).is_ok());
        for invalid in [json!(false), json!(""), json!("x".repeat(64))] {
            assert!(conforms(&relabel, &args(invalid)).is_err());
        }
        let propose = (verb("action_propose").unwrap().params)();
        assert!(
            conforms(
                &propose,
                &json!({"action": set.name, "args": args(json!("Demo"))})
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod label_tests {
    use super::*;
    use crate::limits::{ServiceLimit, check};
    use serde_json::json;

    #[test]
    fn bound_labels_resolve_only_the_own_tenant_and_services() {
        let v = crate::verb("service_labels_set").unwrap();
        let mut args = json!({"name":"api","labels":{"hold":"true"}});
        resolve(v, "abcdefgh", &mut args).unwrap();
        assert_eq!(args["tenant"], "abcdefgh");
        for tenant in ["ijklmnop", ""] {
            assert!(
                resolve(
                    v,
                    "abcdefgh",
                    &mut json!({"tenant":tenant,"name":"api","labels":{}})
                )
                .is_err()
            );
        }
        let limit = ServiceLimit::parse("abcdefgh/api").unwrap();
        assert!(check(v, &limit, &args).is_ok());
        assert!(
            check(
                v,
                &limit,
                &json!({"tenant":"abcdefgh","name":"other","labels":{}})
            )
            .is_err()
        );
        assert!(check(v, &limit, &json!({"name":"api","labels":{}})).is_err());
        let own = ServiceLimit::parse("api").unwrap();
        assert!(check(v, &own, &json!({"name":"api","labels":{}})).is_ok());
        assert!(check(v, &own, &args).is_err());
    }
}
