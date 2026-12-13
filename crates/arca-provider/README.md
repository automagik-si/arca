# arca-provider/v1

This crate reads inventory and compares offers offline. It has no provisioning path. The
caller supplies an operator verification key, a signed host policy, a read grant broker
and a clock in milliseconds. Use a private working directory and trusted test executables.
The shared process host verifies file permissions and executable bytes. It does not
sandbox the interpreter or provide network isolation.

The manifest declares a sibling executable with the same basename, its SHA-256 digest,
the protocol and a list of methods. The first JSON-RPC 2.0 call is `initialize` with
`{"protocol":"arca-provider/v1","schema":1}`. The result adds a duplicate-free subset
of the declared capabilities. Subsequent parameters contain `scope`, `purpose`,
`policy_rev` and `input`. Grant references stay in the caller. Frames include a final
newline and fit in 2 MiB. A typed failure travels in error data with code `-32000`.
Code `-32601` means unsupported. The client discards diagnostic text.

| Method | Input | Result | Offline coverage |
| --- | --- | --- | --- |
| `inventory.discover` | Page query | Page | Rust and Python |
| `inventory.observe` | Resource key | Observation | Rust |
| `capacity.observe` | Resource key | Observation | Rust |
| `inventory.poll` | Operation digest | Progress | Rust |
| `inventory.get` | Resource key | Service graph | Rust |
| `quote.get` | Host or endpoint spec and digest | Quotes | Rust and Python |

The wire types in [wire.rs](src/wire.rs) define the schema. [The Python fixture](tests/fixtures/provider.py)
independently encodes a native offer and checks the requested spec digest. Digests use
SHA-256 over the domain prefix and canonical JSON. Prefixes are `arca-provider/v1/spec`
and `arca-provider/v1/policy`, each followed by a zero byte. The detached Ed25519
signature covers the 32 policy digest bytes. The operator binds each connector class
to an executable digest and account. Marketplace, rental GPU, notebook and unreviewed
connectors can only handle synthetic workloads. Dedicated inventory is comparison-only.

Evaluate quotes against the verified policy before selecting a destination. Its target
list binds approved shapes to resources and sets the validity window for independent
location, identity, physical host and latency evidence. The first ranked entry wins.
An empty ranking holds placement. Prices cover one common workload horizon. Overhead
includes all costs outside compute and transfer. Unknown credits, costs or quota
exclude the offer. Comparing a quote never adopts a resource or spends money.
