use super::*;
use serde_json::{Value, json};

fn key(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

fn peer(name: &str, byte: u8, allowed_ips: &[&str]) -> Value {
    json!({
        "name": name,
        "publicKey": key(byte),
        "endpoint": "198.51.100.2:51820",
        "allowedIps": allowed_ips,
        "persistentKeepalive": 25,
    })
}

fn config_json() -> Value {
    json!({
        "storage": {
            "underlayMtu": 9000,
            "address": "10.251.10.1/30",
            "privateKeyFile": "/etc/arca/storage.key",
            "peers": [peer("node-b", 1, &["10.251.10.2/32"])],
        },
        "mesh": {
            "underlayMtu": 9000,
            "address": "2001:db8:1::1/64",
            "privateKeyFile": "/etc/arca/mesh.key",
            "peers": [peer("node-b", 2, &["2001:db8:1::2/128"])],
        }
    })
}

fn config() -> FabricConfig {
    let fabric: FabricConfig = serde_json::from_value(config_json()).unwrap();
    fabric.validate().unwrap();
    fabric
}

#[test]
fn config_defaults_each_plane_and_refuses_inline_key_material() {
    let fabric = config();
    assert_eq!(fabric.storage.interface, "wg-arca-stor");
    assert_eq!(fabric.mesh.interface, "wg-arca-mesh");
    assert_eq!(fabric.storage.mtu, 8920);
    assert_eq!(fabric.mesh.mtu, 8920);
    assert_eq!(fabric.storage.listen_port, 51820);
    assert_eq!(fabric.mesh.listen_port, 51821);
    let mut value = config_json();
    value["mesh"]["privateKey"] = json!("inline-key");
    assert!(serde_json::from_value::<FabricConfig>(value).is_err());
}

#[test]
fn config_refuses_invalid_plane_and_peer_fields() {
    for (pointer, value, message) in [
        ("/mesh/interface", json!("wg-arca-stor"), "interfaces"),
        ("/mesh/interface", json!("wg/mesh"), "mesh.interface"),
        (
            "/mesh/interface",
            json!("aaaaaaaaaaaaaaaa"),
            "mesh.interface",
        ),
        ("/mesh/mtu", json!(1279), "mesh.mtu"),
        ("/mesh/mtu", json!(8921), "mesh.mtu"),
        ("/mesh/underlayMtu", json!(8999), "mesh.underlayMtu"),
        ("/mesh/listenPort", json!(0), "mesh.listenPort"),
        ("/mesh/listenPort", json!(51820), "listen ports"),
        ("/mesh/address", json!("2001:db8::1/129"), "mesh.address"),
        ("/mesh/address", json!("10.251.10.2/32"), "overlap"),
        ("/mesh/address", json!("0.0.0.0/0"), "overlap"),
        (
            "/mesh/privateKeyFile",
            json!("mesh.key"),
            "mesh.privateKeyFile",
        ),
        (
            "/mesh/privateKeyFile",
            json!("/etc/arca/mesh\n[Network]"),
            "mesh.privateKeyFile",
        ),
        ("/mesh/peers/0/name", json!(""), "peers[0].name"),
        (
            "/mesh/peers/0/publicKey",
            json!(STANDARD.encode([0; 31])),
            "peers[0].publicKey",
        ),
        ("/mesh/peers/0/allowedIps", json!([]), "peers[0].allowedIps"),
        (
            "/mesh/peers/0/allowedIps",
            json!(["192.0.2.1/33"]),
            "peers[0].allowedIps",
        ),
    ] {
        let mut source = config_json();
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        source.pointer_mut(parent).unwrap()[key] = value;
        let fabric: FabricConfig = serde_json::from_value(source).unwrap();
        assert!(
            fabric.validate().unwrap_err().contains(message),
            "{pointer}"
        );
    }

    let mut fabric = config();
    fabric.storage.address = "2001:db8:1::123/80".into();
    assert!(fabric.validate().unwrap_err().contains("overlap"));
    let mut fabric = config();
    fabric.mesh.peers.push(fabric.mesh.peers[0].clone());
    assert!(fabric.validate().unwrap_err().contains("unique"));
}

#[test]
fn config_rejects_overlapping_allowed_ips_across_peers_in_each_plane() {
    for (plane, cidr, overlapping) in [
        ("storage", "192.0.2.2/24", "192.0.2.3/32"),
        ("mesh", "2001:db8:1::2/128", "2001:db8:1::2/128"),
    ] {
        let mut value = config_json();
        value[plane]["peers"] = json!([
            peer("node-b", 1, &[cidr]),
            peer("node-c", 2, &[overlapping]),
        ]);
        let fabric: FabricConfig = serde_json::from_value(value).unwrap();
        assert_eq!(
            fabric.validate().unwrap_err(),
            format!("fabric.{plane}.peers[1].allowedIps must not overlap routes of other peers")
        );
    }
}

#[test]
fn config_rejects_flag_like_interface_names() {
    let mut fabric = config();
    fabric.mesh.interface = "-foo".into();
    assert!(fabric.validate().unwrap_err().contains("mesh.interface"));
}

#[test]
fn config_rejects_all_zero_public_keys() {
    let mut fabric = config();
    fabric.mesh.peers[0].public_key = key(0);
    assert!(
        fabric
            .validate()
            .unwrap_err()
            .contains("peers[0].publicKey")
    );
}

#[test]
fn rendering_is_stable_and_mesh_hints_come_only_from_host_routes() {
    let mut value = config_json();
    value["mesh"]["peers"] = json!([
        peer("zeta", 3, &["2001:db8:5::/64"]),
        peer(
            "alpha",
            4,
            &[
                "10.251.11.2/32",
                "2001:db8:1::2/128",
                "10.251.11.2/32",
                "10.251.12.0/24"
            ]
        ),
        peer("beta", 5, &["10.251.11.3/32"]),
    ]);
    value["mesh"]["peers"][1]["linkPort"] = json!(7100);
    value["mesh"]["privateKeyFile"] = json!("/etc/arca/mesh%1.key");
    let mut fabric: FabricConfig = serde_json::from_value(value).unwrap();
    fabric.validate().unwrap();
    let rendered = render_plane_config(&fabric.mesh);
    assert!(rendered.contains("PrivateKeyFile=/etc/arca/mesh%1.key\n"));
    assert!(!rendered.contains("PrivateKey="));
    assert!(rendered.contains("[Network]\nAddress=2001:db8:1::1/64"));
    assert!(rendered.find(&key(4)).unwrap() < rendered.find(&key(3)).unwrap());
    fabric.mesh.peers.reverse();
    assert_eq!(rendered, render_plane_config(&fabric.mesh));
    assert_eq!(
        fabric.mesh_link_hints(),
        BTreeMap::from([
            (
                "alpha".into(),
                vec![
                    "10.251.11.2:7100".parse().unwrap(),
                    "[2001:db8:1::2]:7100".parse().unwrap()
                ]
            ),
            ("beta".into(), vec!["10.251.11.3:7000".parse().unwrap()]),
        ])
    );
}

struct Probe {
    storage_mtu: u16,
    mesh_age: u64,
}

impl FabricProbe for Probe {
    fn interface_up(&self, _: &str) -> Result<bool, ProbeError> {
        Ok(true)
    }

    fn mtu(&self, interface: &str) -> Result<u16, ProbeError> {
        Ok(if interface == "wg-arca-stor" {
            self.storage_mtu
        } else {
            9000
        })
    }

    fn handshake_ages(&self, interface: &str) -> Result<BTreeMap<String, u64>, ProbeError> {
        if interface == "wg-arca-stor" {
            Ok(BTreeMap::from([(key(1), 1)]))
        } else {
            Ok(BTreeMap::from([(key(2), self.mesh_age)]))
        }
    }
}

#[test]
fn every_peer_recommends_the_witness_only_when_both_planes_are_lost() {
    let mut fabric = config();
    let mut stranded = fabric.mesh.peers[0].clone();
    stranded.name = "node-c".into();
    stranded.public_key = key(3);
    fabric.mesh.peers.push(stranded);
    for (storage_mtu, mesh_age, expected, reachable) in [
        (8920, 179, PeerFabricState::BothUp, true),
        (
            8919,
            179,
            PeerFabricState::SinglePlaneDegraded {
                degraded: FabricPlane::Storage,
            },
            true,
        ),
        (
            8920,
            180,
            PeerFabricState::SinglePlaneDegraded {
                degraded: FabricPlane::Mesh,
            },
            true,
        ),
        (8919, 180, PeerFabricState::BothPlanesLost, false),
    ] {
        let health = fabric.probe(&Probe {
            storage_mtu,
            mesh_age,
        });
        let peer = &health.peers["node-b"];
        assert_eq!(peer.state, expected);
        assert_eq!(peer.peer_reachable, reachable);
        assert_eq!(
            peer.recommendation,
            if reachable {
                "LocalSteadyState"
            } else {
                "ConsultWitness"
            }
        );
        assert_eq!(
            health.peers["node-c"].state,
            PeerFabricState::BothPlanesLost
        );
        assert_eq!(health.peers["node-c"].recommendation, "ConsultWitness");
    }
}

#[test]
fn handshake_parser_ignores_unseen_and_future_timestamps() {
    let rows = format!("{}\t900\n{}\t0\n{}\t1001\n", key(1), key(2), key(3));
    assert_eq!(
        handshake_ages("mesh", &rows, 1000),
        Some(BTreeMap::from([(key(1), 100)]))
    );
    assert_eq!(handshake_ages("mesh", "bad data", 1000), None);
}
