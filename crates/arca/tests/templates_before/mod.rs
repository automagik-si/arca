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
        "postgres-autopg.json" => {
            let secrets =
                &now[now.find("  \"env\":").unwrap()..now.find("  \"generate\":").unwrap()];
            now.replace(
                secrets,
                "  \"env\": { \"POSTGRES_PASSWORD\": \"{{secret:POSTGRES_PASSWORD}}\" },\n  \"secrets\": [\"POSTGRES_PASSWORD\"],\n",
            )
            .replace("  \"health\": { \"port\": 5432 },\n", "")
            .replace(",\n  \"runTmpfs\": false", "")
            .replace(", which Arca makes at create and never shows", "")
            .replace("  \"generate\": { \"POSTGRES_PASSWORD\": \"\" },\n", "")
            .replace(
                "  \"data\": { \"path\": \"/var/lib/autopg/data\", \"uid\": 1000, \"gid\": 1000, \"size\": \"20GiB\" },\n",
                "",
            )
        }
        "postgres-autopg.sh" => {
            let header = now.split_once("set -eu\n").unwrap().0;
            let setup = &now[now.find("SETTINGS=").unwrap()..now.find("\nprovision() {").unwrap()];
            let app_sql = &now[now.find("  # Local provisioning").unwrap()
                ..now.find("SET log_statement = 'none';").unwrap()];
            let hba = &now[now
                .find("  if [ \"$SUBNET\" ]; then\n    # Suppress errors")
                .unwrap()
                ..now
                    .find("  echo \"postgres-autopg: database app and role app ready")
                    .unwrap()];
            let launch = &now[now.find("# $$ is the service process.").unwrap()
                ..now.rfind("\nexec autopg postmaster").unwrap()];

            now.replace(
                header,
                r#"# The postgres-autopg service's entrypoint (templates/postgres-autopg.json reads it in, put on one line by services.ts
# `scriptArg`, as `sh -ec <it> postgres-autopg`; arca-demo-automagik-omni Group 5, coordinator rulings 1 and 3). It runs
# as the image's own user (autopg) in ghcr.io/automagik-si/autopg, whose `autopg postmaster` alone listens on loopback
# only, with initdb's loopback-only pg_hba.conf and no database but postgres. So it:
# - writes $AUTOPG_CONFIG_DIR/settings.json so postgres listens on every address (postgres._extra.listen_addresses:
#   autopg reads it from that file only, no variable);
# - starts the provisioner in the background, then execs the image's own command, `autopg postmaster`, as the service;
# - the provisioner waits for the Unix socket, then makes role `app` (LOGIN, no other right, password POSTGRES_PASSWORD,
#   the service's write-only secret) and database `app` owned by it, with schema public its own, without logging the
#   statement; appends one pg_hba.conf rule, `host app app samenet scram-sha-256` (the service subnet: the NIC ACL decides
#   which consumer reaches 5432), and reloads. The superuser keeps initdb's loopback-only rules (autopg's own admin pool
#   uses it with its built-in password). It runs again at every start: the role's password follows the secret.
# One database and role per postgres service (ruling 3). A provisioning failure stops the postmaster, so the service
# stops and its log (service_logs) says why. Every name here is fixed; only the password comes from the environment.
"#,
            )
            .replace(
                setup,
                r#"PORT=5432
RULE='host app app samenet scram-sha-256'

: "${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is not set (service_secret_set)}"
case "$POSTGRES_PASSWORD" in
  *[!A-Za-z0-9._~-]*)
    echo 'postgres-autopg: POSTGRES_PASSWORD must be letters, digits and . _ ~ - only: it goes into DATABASE_URL as it is' >&2
    exit 64
    ;;
esac
printf '{"postgres":{"_extra":{"listen_addresses":"*"}}}\n' > "${AUTOPG_CONFIG_DIR:-/var/lib/autopg}/settings.json"
"#,
            )
            .replace(
                app_sql,
                "  psql -X -q -v ON_ERROR_STOP=1 -h \"$SOCK\" -p \"$PORT\" -U postgres -d postgres -v pw=\"$POSTGRES_PASSWORD\" <<'SQL'\n",
            )
            .replace(
                hba,
                r#"  if ! grep -qxF "$RULE" "$DATA/pg_hba.conf"; then
    printf '# postgres-autopg (templates/postgres-autopg.sh): the app role from the service subnet\n%s\n' "$RULE" >> "$DATA/pg_hba.conf"
  fi
  psql -X -q -v ON_ERROR_STOP=1 -h "$SOCK" -p "$PORT" -U postgres -d postgres -c 'SELECT pg_reload_conf()' > /dev/null
"#,
            )
            .replace(
                launch,
                r#"# $$ is this shell, which the exec below turns into the postmaster.
main=$$
(provision || { echo 'postgres-autopg: provisioning failed; stopping the postmaster' >&2; kill -TERM "$main"; }) &"#,
            )
        }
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
    let before_workloads = json
        .replace(" Firecracker v0 lacks the Incus Caddyfile API.", "")
        .replace(
            "  \"firecracker\": { \"role\": \"app\", \"uid\": 0, \"gid\": 0 },\n",
            "",
        );
    let cloudflare_json = before_workloads
        .replace(before_workloads.lines().nth(2).unwrap(), prior_description)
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
    let part = |from: &str, to: &str| {
        let start = script.find(from).unwrap();
        &script[start..start + script[start..].find(to).unwrap()]
    };
    let before_check = script
        .replace(part("#\n# A running Caddy took", "set -eu\n"), "")
        .replace(part("takes() {", "if arcas \"$LIVE\""), "")
        .replace(
            part("  if cmp -s", "    { cp \"$LIVE\""),
            "  if ! cmp -s \"$LIVE\" \"$KEPT\"; then\n",
        )
        .replace(
            "elif arcas \"$KEPT\"; then\n  back\n",
            "elif arcas \"$KEPT\"; then\n  { cp \"$KEPT\" \"$LIVE.arca-new\" && chmod 600 \"$LIVE.arca-new\" && mv -f \"$LIVE.arca-new\" \"$LIVE\"; } || true\n",
        );
    let before_check_hash = "39db21ce62d57e421843e75fcae5fdb2cd42e737fd484155597b2d905a392b07";
    assert_eq!(
        arca_kernel::canon::Digest::of(before_check.as_bytes()).to_hex(),
        before_check_hash
    );
    assert!(arca::cmd_templates::EARLIER.contains(&("arca-edge.sh", before_check_hash)));
    let old_script = before_check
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
    let before_workloads_hash = "7e351760a688bb61d5ec4f0f9514c3d3418f906453ea5e88c9cc6050f60e0886";
    assert_eq!(
        arca_kernel::canon::Digest::of(before_workloads.as_bytes()).to_hex(),
        before_workloads_hash
    );
    assert!(arca::cmd_templates::EARLIER.contains(&("arca-edge.json", before_workloads_hash)));
    fs::write(dir.join("arca-edge.json"), before_workloads).unwrap();
    let report = arca::cmd_templates::install_into(&dir, false).unwrap();
    assert_eq!(report["replaced"], serde_json::json!(["arca-edge.json"]));
    assert_eq!(
        fs::read_to_string(dir.join("arca-edge.json")).unwrap(),
        json
    );
    fs::remove_dir_all(dir).unwrap();
}
