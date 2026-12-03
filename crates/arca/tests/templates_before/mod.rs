//! Shipped template files as an earlier release shipped them, for the tests of `templates install`, `arca init` and
//! the installer. No copy of an old file is kept here: each is made from this release's file and proven by its hash.

/// A shipped Postgres file exactly as release 0.12.0 shipped it, made from this release's file by undoing what
/// changed since. The caller checks its hash against `cmd_templates::EARLIER`, which proves it is that file byte for
/// byte.
pub fn postgres_file_of_0_12_0(name: &str) -> String {
    let now = arca::cmd_templates::SHIPPED
        .iter()
        .find(|(shipped, _)| *shipped == name)
        .map(|(_, text)| *text)
        .expect("a shipped file");
    let before = match name {
        "postgres-autopg.json" => now
            .replace("  \"health\": { \"port\": 5432 },\n", "")
            .replace(",\n  \"runTmpfs\": false", "")
            .replace(", which Arca makes at create and never shows", "")
            .replace("  \"generate\": { \"POSTGRES_PASSWORD\": \"\" },\n", "")
            .replace(
                "  \"data\": { \"path\": \"/var/lib/autopg/data\", \"uid\": 1000, \"gid\": 1000, \"size\": \"20GiB\" },\n",
                "",
            ),
        "postgres-autopg.sh" => now.replace(
            "is not set: this service was created from a template that did not make it (arca templates install, then create it again; or service_secret_set)",
            "is not set (service_secret_set)",
        ),
        other => panic!("{other} did not change since 0.12.0"),
    };
    let digest = arca_kernel::canon::Digest::of(before.as_bytes()).to_hex();
    assert!(
        arca::cmd_templates::EARLIER
            .iter()
            .any(|(earlier, hash)| *earlier == name && *hash == digest),
        "{name} as rebuilt here is not the file 0.12.0 shipped ({digest})"
    );
    before
}

#[test]
fn the_edge_template_and_script_are_replaced_from_each_previous_version() {
    use std::{fs, time::SystemTime};

    let shipped = |name| {
        arca::cmd_templates::SHIPPED
            .iter()
            .find(|(shipped, _)| *shipped == name)
            .unwrap()
            .1
    };
    let json = shipped("arca-edge.json");
    let prior_description = r#"  "description": "This node's edge: Caddy 2.11.9 with the Cloudflare DNS module (caddybuilds/caddy-cloudflare by digest). It serves the node's routes (route_add): https names passed to instances of this node, certificates by Cloudflare DNS challenge. Arca writes its whole Caddyfile and reloads it. Listens on 443 of one address in kernel.serviceListenAddresses; the port device sends the PROXY header. Set CLOUDFLARE_API_TOKEN (Zone DNS Edit) with service_secret_set. Its create runs only from an approved proposal.","#;
    let cloudflare_json = json
        .replace(json.lines().nth(2).unwrap(), prior_description)
        .replace("ghcr.io/automagik-si/arca-edge", "docker.io/caddybuilds/caddy-cloudflare")
        .replace(
            "ffc1b7a09cdfc429993b46e20a4aab53cf280b2ed2e60b2eb09314bf510627bd",
            "17505a5e55432764957953787b065f400a1f1a0c280c3b4da2c99ce4746708d6",
        )
        .replace(
            "  \"env\": {\n    \"CLOUDFLARE_API_TOKEN\": \"{{secret:CLOUDFLARE_API_TOKEN}}\",\n    \"TS_AUTHKEY\": \"{{secret:TS_AUTHKEY}}\"\n  },",
            "  \"env\": { \"CLOUDFLARE_API_TOKEN\": \"{{secret:CLOUDFLARE_API_TOKEN}}\" },",
        )
        .replace(", \"TS_AUTHKEY\"],\n  \"optionalSecrets\": [\"TS_AUTHKEY\"],", "],");
    let before_tunnel_json = cloudflare_json
        .replace("\"ports\": [443, 8080]", "\"ports\": [443]")
        .replace(", \"CLOUDFLARE_INGRESS_TOKEN\"", "")
        .replace(", \"ARCA_EDGE_TUNNEL_TARGET\": \"{{host}}:8080\"", "");
    let script = shipped("arca-edge.sh");
    let old_script = script
        .replace("the arca-edge image (Alpine, BusyBox)", "the caddybuilds/caddy-cloudflare image (Alpine, busybox)")
        .replace("# The ARCA_EDGE_* overrides are for tests.", "# The two ARCA_EDGE_* names are for the tests; the image sets neither.")
        .replace(
            "# caddy-tailscale reads optional TS_AUTHKEY directly from the process environment.\nTSNET=$(dirname \"$KEPT\")/tsnet\n(umask 077; mkdir -p \"$TSNET\")\nchmod 700 \"$TSNET\"\n",
            "",
        );
    let template: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(template["privatePort"]["port"], 443);
    assert_eq!(template["ports"], serde_json::json!([443, 8080]));
    assert_eq!(
        template["optionalSecrets"],
        serde_json::json!(["TS_AUTHKEY"])
    );

    let dir = std::env::temp_dir().join(format!(
        "arca-templates-edge-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    fs::create_dir(&dir).unwrap();
    for (old_json, hash) in [
        (
            before_tunnel_json,
            "8ef8905ac30500699bc459bf1c5c00edbb3cb2fb853563f0965cc75d43c48b2c",
        ),
        (
            cloudflare_json,
            "3b5363afd38986acb2cb53e7f8b14a7a45b3d1d1278e83fe8da8e88c57ce58a3",
        ),
    ] {
        for (name, old, hash) in [
            ("arca-edge.json", old_json.as_str(), hash),
            (
                "arca-edge.sh",
                old_script.as_str(),
                "0ede6b7c01eae8797786cb34d0485bbd741b8022c15299cc348b8eac3710f744",
            ),
        ] {
            assert_eq!(
                arca_kernel::canon::Digest::of(old.as_bytes()).to_hex(),
                hash
            );
            assert!(arca::cmd_templates::EARLIER.contains(&(name, hash)));
            fs::write(dir.join(name), old).unwrap();
        }
        let report = arca::cmd_templates::install_into(&dir, false).unwrap();
        assert_eq!(
            report["replaced"],
            serde_json::json!(["arca-edge.json", "arca-edge.sh"])
        );
        for name in ["arca-edge.json", "arca-edge.sh"] {
            assert_eq!(fs::read_to_string(dir.join(name)).unwrap(), shipped(name));
        }
    }
    fs::remove_dir_all(dir).unwrap();
}
