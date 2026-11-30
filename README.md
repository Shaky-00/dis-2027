# DIS-reconstruct

This project reconstructs the DNS identifier registration, management, authorization, and resolution components described in [Data Interoperating Architecture (DIA): Decoupling Data and Applications to Give Back Your Data Ownership](https://ieeexplore.ieee.org/document/10197025) and [Dominate data by yourself: a decentralized scheme for data interoperation when data is decoupled from applications](https://link.springer.com/article/10.1007/s11280-025-01337-z), following the designs described in the papers.

## System design

### Source architecture and reconstruction scope

The source architecture connects blockchain-based management to identifier resolution. The later paper extends this architecture with a data discovery service. End users manage their data and authorizations; applications use these services to locate and access data held in personal data stores.

![DIA conceptual architecture with the reconstructed components highlighted](docs/images/dia-scope.svg)

**Figure attribution:** This schematic is redrawn with reference to the original DIA architecture figure in Figure 1 of [Data Interoperating Architecture (DIA): Decoupling Data and Applications to Give Back Your Data Ownership](https://ieeexplore.ieee.org/document/10197025) and Figure 4 of [Dominate data by yourself: a decentralized scheme for data interoperation when data is decoupled from applications](https://link.springer.com/article/10.1007/s11280-025-01337-z). The layout is simplified, and colors identify the components covered by this reconstruction.

DIS-reconstruct implements the identity, data, and authorization management components and their connection to identifier resolution, highlighted in green. Metadata discovery is an adjacent service in the source architecture. Personal data storage and access control run in external services.

### Reconstructed implementation

![DIS-reconstruct components and request, publication, and query paths](docs/images/implementation.svg)

| Source component | Implementation in this repository |
|---|---|
| Identity Management | Fabric contracts register user and application identifiers with public keys and verify signed management requests. |
| Data Management | Fabric contracts register data identifiers and update their owner, address, and submitted data signature. Registration profiles are stored as metadata. |
| Authorization Management | Fabric contracts record application requests, owner decisions, and changes to authorization status, permissions, recipients, and expiration. |
| Update Identifier | The synchronization service resumes from its persistent Redis checkpoint, or reconstructs current state from committed events when the cache is absent, then applies later events incrementally. |
| Identifier System | CoreDNS with the disredis plugin returns public keys, data attributes, and authorization records that consumers use for resolution, authentication, and authorization checks. |

Users and applications sign management requests and submit them through the DIS API. Fabric contracts check signatures, ownership, and operation conditions; Fabric validates endorsements and commits transactions. The synchronization service publishes the resulting records to Redis, and CoreDNS answers identifier queries. A successful ledger commit and a DNS-visible update are separate completion points.

External data services retain the original payloads and perform requester authentication and access control using the relevant records. The reconstruction supplies the identity, data, and authorization records used by those services.

Fabric peer, orderer, and chaincode processes can run on one or multiple machines. The API, synchronization service, Redis, and CoreDNS currently run on the controller. See the [experiment deployment guide](docs/experiment-deployment.md) for configurable organization counts and node placement.

## File-backed development quickstart

From the repository root in Linux or WSL, with Go 1.23.4+ and Python 3.9+:

~~~bash
mkdir -p runtime/direct/bin
go build -buildvcs=false -o runtime/direct/bin/ ./cmd/dis-api ./cmd/dis-cli
python3 scripts/direct-auth.py setup
~~~

Start the API in the foreground:

~~~bash
runtime/direct/bin/dis-api -listen 127.0.0.1:8080 -state runtime/direct/dev/state.json -resource-policy runtime/direct/dev/resource-policy.json -direct-policy runtime/direct/dev/direct-policy.json -resource-dir runtime/direct/dev/resources
~~~

In another terminal at the repository root, run `python3 scripts/direct-auth.py run`.
The client uses separate A and B keys, associates both identities, and registers and publishes
an object to B. A approves a request for the `label` field. B reads the projected bytes,
A revokes the grant, and B queries the change and retries the read. The script also
checks that B cannot approve and that both legacy prefixes accept signed transactions and identity lookup.

Setup runs once per directory. It generates three private keys locally using `dis-cli keygen`:
A, B and the development source issuer. The server reads only the policy files and public keys.
`runtime/direct/dev/resource-policy.json` specifies which key and actor control the example source.
`runtime/direct/dev/direct-policy.json` configures the source issuer's key and trusted schemes,
the service's signing basis, and `reference_base` for the returned reference URLs.
`-resource-dir` enables O13. The operator provisions a regular `<Data_DOI>.json` file
for each resource in this directory. The demo writes one two-field fixture when it registers
its object. The adapter reads UTF-8 JSON objects up to 1 MiB, and a field grant covers the
entire value of each named top-level field. An older demo directory can be reused after
`mkdir -p runtime/direct/dev/resources`.
Press Ctrl+C to stop. Keep `runtime/direct/dev/state.json` and the resource directory to resume, or use
`--directory` on both script invocations and new file paths on the server for a clean run.

For a lab server, use the same binary behind an HTTPS reverse proxy, keep the state file in a
persistent directory, and provision your own issuer and controller keys and policies.
Set `reference_base` to the external HTTPS origin and set `-service-doi` and
`-capabilities-url` to the lab service name and public capabilities URL.
The development HTTP origin is restricted to a loopback IP. Preserve issued URLs when changing
hosts. The file store supports a single server process per state path.
See the [HTTP contract](api/openapi.yaml) and the signed requests in
[`scripts/direct-auth.py`](scripts/direct-auth.py) for direct API clients.

The maintained transaction and lookup endpoints are under `/legacy`. Existing `/v1`
clients reach the same handlers directly. Both prefixes accept the original signed transaction
envelope. O01 advertises the DIP routes, including O09 and O12 when direct authorization is enabled,
and O13 when a local content directory or HTTP resource mapping is configured.

### External HTTP source for O13

The source exposes `GET /records/{native_id}`. A successful response is a UTF-8 JSON object
with `Content-Type: application/json` and a body up to 1 MiB. The source does not implement DIP.
Its deployment config maps registered DOIs to native IDs as strings, preserving leading zeros:

~~~json
{
  "base_url": "http://127.0.0.1:8091",
  "timeout_ms": 2000,
  "objects": {"sample-http.data.dev.example": "00123"}
}
~~~

`base_url` is a single HTTPS origin, or an HTTP origin on a literal loopback address for
development. The adapter uses the configured origin and accepts native IDs of up to 128
characters made of ASCII letters, digits, dots, underscores, tildes or hyphens and starting
with a letter or digit. It sends a GET without forwarding DIS credentials. Redirects are rejected.
An unreachable source, upstream HTTP error or timeout returns DIP `503 status_unavailable`.
Unsupported response formats return `403 delivery_denied`. If both inputs are configured,
mapped DOIs use HTTP and all other DOIs use the local directory. A failed mapped read stays
failed even when a file with that DOI exists. DIS checks the current grant before reading and
again at release, and sends only authorized fields.

The optional Python demo source is a separate file. Copy `dis-source-demo/server.py` beside the
clone, or point the same commands at another source implementing the contract above. Start the
demo source in its own terminal:

~~~bash
python3 ../dis-source-demo/server.py --host 127.0.0.1 --port 8091
curl -fsS http://127.0.0.1:8091/records/00123
~~~

After building with the quickstart command, use a fresh directory for this demo:

~~~bash
python3 scripts/direct-auth.py setup --directory runtime/direct/http-dev --http-source http://127.0.0.1:8091
runtime/direct/bin/dis-api -listen 127.0.0.1:8080 \
  -state runtime/direct/http-dev/state.json \
  -resource-policy runtime/direct/http-dev/resource-policy.json \
  -direct-policy runtime/direct/http-dev/direct-policy.json \
  -http-resources runtime/direct/http-dev/http-resources.json
~~~

In a client terminal, run `python3 scripts/direct-auth.py run --directory runtime/direct/http-dev`.
This reads `label` with B's grant and verifies that the original read fails after A revokes it.
Stop the Python source with Ctrl+C, then run
`python3 scripts/direct-auth.py check-source-down --directory runtime/direct/http-dev` to verify
the upstream failure with a separate active grant.

### Discovery and versioned authorization rules

`POST /resource-search` (O05) searches the file backend's configured `data_zone`, listed in
O01 `Search_Ranges`. Text matching is a case-insensitive substring of published `Label`
or `Object_Type`. Filters match either field exactly. Conditions are combined with AND.
Each page contains up to 20 visible matches in DOI order. Continue with the same identity
and conditions. Cursors expire when the API restarts. Queries never use the owner's draft view.
Related-object queries return `unsupported_constraint` until confirmed relationships can be disclosed.

For O06, the controller supplies the same trusted basis used for O03 and O08. The configured
file backend accepts deployed, immutable rule versions by HTTPS `Rule_Ref` and applies them
immediately. Inline rules, scheduled activation and delegated policy management are outside
this profile. A later assignment affects future O08 approvals and direct grants. The current
assignment and an idempotent change receipt are persisted. The API checks that the assignment
and verified decision input still match when committing a new grant.
For policy-governed issuance, the grant stores the assignment's `Policy_Ref` and
versioned `Rule_Ref`. The deciding controller can see both references through O09 after
the assignment changes. Grants issued without this provenance omit both fields.

Run OPA 1.x on a loopback port with the example modules. The policy server authorizer allows
the demo decision and health endpoints. Keep each versioned decision document immutable.

~~~bash
opa run --server --addr=127.0.0.1:8181 --authorization=basic \
  deploy/opa/label_v1.rego deploy/opa/server_authz.rego
~~~

Create `runtime/direct/opa-policy.json` with this versioned deployment catalog:

~~~json
{
  "base_url": "http://127.0.0.1:8181",
  "rules": {
    "https://policy.dev.example/dis/labels/v1": {
      "version": "v1",
      "decision_path": "/v1/data/dis/label_v1"
    }
  }
}
~~~

Start the file-backed quickstart with `-opa-policy runtime/direct/opa-policy.json` added to
`dis-api`. For a fresh demo directory, run:

~~~bash
python3 scripts/direct-auth.py run --policy-ref https://policy.dev.example/dis/labels/v1
~~~

Stop the demo OPA process and run `python3 scripts/direct-auth.py check-opa-down` to check that
the API refuses to issue a new grant while the existing label grant still works. The adapter
posts to the configured OPA Data API and checks both the boolean decision and its version.
[OPA Data API reference](https://www.openpolicyagent.org/docs/rest-api)

### One-level delegation with the file backend

O07 and O08 carry separate `Scope` and `Delegable_Scope`. A names downstream executors
and recipients in the latter. With an assigned OPA rule, issuing active delegation authority
requires both `allow: true` and explicit `allow_delegation: true` in the versioned decision.
The previous `label_v1` example only grants direct use. For the delegation demo, load
`deploy/opa/delegation_v1.rego` alongside the two modules above and add this entry under `rules`:

~~~json
"https://policy.dev.example/dis/delegation/v1": {
  "version": "v1",
  "decision_path": "/v1/data/dis/delegation_v1"
}
~~~

`POST /delegations` (O11) accepts a direct parent held by the signer. Both grants must be
issued by the same authorization service. Use the parent reference as `Decision_Basis_Ref`.
The child retains the parent's applicable use context and deadline. Each child executor and
recipient is the named grantee and must be allowed by the parent. An omitted `Fields` means
the whole object and cannot bypass a finite field boundary. Children cannot delegate further.

O12 narrows `Scope`, `Delegable_Scope`, or both. To remove only delegation, send
`"Delegable_Scope":{"Actions":[]}` in a narrow request and omit `Scope`.
O09 reports the state of the queried record even after a parent scope changes. When available,
`Effective_Scope` is an advisory view of the current child/parent intersection. O13 checks
the actual request and parent scope again before release. Removing delegation alone leaves
the child record `active` and returns `403 scope_denied` on child reads. B can still read
under the parent's own `Scope`. An actual parent or child revocation returns `403 grant_revoked`.
Missing or unverifiable parent state returns `503 status_unavailable`. Partial narrowing
keeps the intersecting fields available. Use a new request ID if the previous execution
returned a different projection. Older grants without a delegated scope give no power to delegate.

Use a fresh local directory and the existing file-backed quickstart with the OPA catalog:

~~~bash
python3 scripts/direct-auth.py setup --delegation
# Start OPA with both versioned rule modules and start DIS with -opa-policy.
python3 scripts/direct-auth.py run-delegation
# Restart the DIS process with the same state file.
python3 scripts/direct-auth.py check-delegation-restart
~~~

Cross-service parent lookup, O10 acceptance and additional levels of delegation are outside
this profile.

## Install and build

Use a Linux amd64 machine with Git, Go 1.23.4 or later, Python 3.9 or later with venv support, a C compiler, make, and curl. Multi-machine deployment also requires rsync and noninteractive SSH access from the controller to workers.

~~~bash
git clone https://github.com/han-ry19/DIS-reconstruct.git
cd DIS-reconstruct
python3 -m venv .venv
. .venv/bin/activate
python -m pip install PyYAML
python scripts/bootstrap.py
go build -o bin/ ./cmd/...
~~~

The bootstrap script installs Fabric 2.4.9, CoreDNS 1.12.0 release assets, and Redis 7.2.5 under runtime/tools. The Go build creates the application commands and CoreDNS with the project's Redis plugin. See the [running guide](docs/runbook.md) for offline installation and verification options.

## Run on one machine

The repository-root [config.yaml](config.yaml) provides public example defaults for the runtime directory, network topology, Gateway concurrency, and service ports. Adjust these values for your deployment. After building, run:

~~~bash
./run.sh plan     # Validate and print the configuration without starting processes
./run.sh          # Start the configured deployment
./run.sh status   # Inspect managed processes
./run.sh down     # Stop the deployment and retain its data
~~~

The default configuration starts four organizations with one peer each, four Raft orderers, and a business endorsement threshold of three organizations. All components run on the same machine. Startup prints the configuration path, runtime directory, node endpoints, endorsement policy, Gateway concurrency, service listeners, and log directories. It reports DIS is ready after the readiness checks pass. Processes continue in the background after the launcher exits.

| Service | Default endpoint |
|---|---|
| HTTP API | 127.0.0.1:38080 |
| Authoritative DNS | 127.0.0.1:38530, UDP and TCP |
| Redis | 127.0.0.1:38679 |

Run the signed registration and authorization example and check serving consistency:

~~~bash
bin/dis-demo -url http://127.0.0.1:38080
bin/dis-sync \
  -redis 127.0.0.1:38679 -check -verify 127.0.0.1:38530
~~~

The serving check compares authoritative DNS with the cached Redis projection. Use the explicit [history audit](docs/runbook.md#audit-committed-history) to compare that projection with Fabric after catch-up.

Certificates, ledger data, publication state, and logs are retained under runtime/configured. Logs are in its fabric/ and services/ subdirectories. Re-running ./run.sh reuses this deployment.

## Run across multiple machines

Peer nodes, Raft orderers, and their associated chaincode processes can run on different machines. The API, event publisher, Redis, and CoreDNS run on the controller. The controller transfers node binaries, certificates, and configuration over SSH and manages the remote processes.

Each worker needs Linux amd64, Python 3, rsync, and a writable dedicated runtime directory. The hostnames, SSH account, and /srv/dis/two-host path below are examples to replace for your deployment. The controller must have noninteractive SSH access to workers. Advertised peer and orderer addresses and their assigned ports must be reachable by the controller and other nodes.

Save the following as config/two-host.yaml, replacing the example addresses, SSH account, and worker directory with your own:

~~~yaml
version: 1
runtime: ../runtime/two-host

network:
  organizations: 3
  peers_per_organization: 1
  orderers: 3
  endorsement_threshold: 2
  gateway_concurrency: 500
  port_base: 21000
  domain: dis-local
  hosts:
    controller:
      address: controller.example.org
    worker:
      address: worker.example.org
      ssh: experiment@worker.example.org
      root: /srv/dis/two-host
  placement:
    peers: [controller, worker, worker]
    orderers: [controller, worker, controller]

services:
  api_port: 45080
  dns_port: 45530
  redis_port: 45679
~~~

This example distributes three organizations' peers and three Raft orderers over two machines, with two-organization business endorsement. Placement lists assign each peer and orderer to a host; they describe process placement rather than one organization per physical machine.

Run every command on the controller with the same configuration file:

~~~bash
./run.sh plan --config config/two-host.yaml
./run.sh up --config config/two-host.yaml
./run.sh status --config config/two-host.yaml
./run.sh down --config config/two-host.yaml
~~~

Relative runtime paths resolve against the configuration file's directory. The example therefore uses ../runtime/two-host. Use a new runtime directory and available ports when changing topology; editing YAML does not change membership in an existing channel. Peer and orderer ports are derived from port_base and printed by plan. See the [configuration guide](config/README.md) and [experiment deployment guide](docs/experiment-deployment.md) for field definitions and port allocation.

The API, DNS, and Redis listeners currently bind to the controller's loopback interface. Applications running on the controller can use them directly. Remote API clients can use an SSH local-forwarding tunnel; remote DNS access requires an appropriate tunnel or an explicit listener configuration change. Remote node logs are stored under the worker's configured runtime directory.

## Documentation

- [Data and authorization management](docs/management-updates.md)
- [Architecture](docs/architecture.md)
- [Mapping to Data Interoperating Architecture (DIA): Decoupling Data and Applications to Give Back Your Data Ownership and Dominate data by yourself: a decentralized scheme for data interoperation when data is decoupled from applications](docs/dia-mapping.md)
- [Implementation decisions](docs/decisions.md)
- [Running guide](docs/runbook.md)
- [System verification](docs/verification.md)
- [Experiment deployment](docs/experiment-deployment.md)
- [Original implementation mapping](docs/original-implementation.md)

### Identifier and authorization rules

Clients generate UUIDv4 data identifiers before signing registration requests; use bin/dis-cli data-id to generate a canonical identifier in the .data zone. Descriptive names are stored in the data profile. An existing authorization record prevents a new application request for the same data/recipient pair, regardless of status or expiration. The current owner updates that record. Ownership transfer preserves existing authorizations and transfers their management to the new owner. See the [running guide](docs/runbook.md#data-identifiers-and-authorization-lifecycle) for details.
