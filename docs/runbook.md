# Running DIS-reconstruct

## Install and build

Use Linux amd64 with Git, Go 1.23.4 or later, Python 3.9 or later with venv support, a C compiler, make, and curl.

~~~bash
git clone https://github.com/han-ry19/DIS-reconstruct.git
cd DIS-reconstruct
python3 -m venv .venv
. .venv/bin/activate
python -m pip install PyYAML
python scripts/bootstrap.py
go build -o bin/ ./cmd/...
~~~

Bootstrap installs Fabric 2.4.9, CoreDNS 1.12.0 release assets, and Redis 7.2.5 under runtime/tools. The build produces the application commands and CoreDNS with the Redis plugin. Offline archives can be supplied with --archive, --coredns-archive, and --redis-archive; use python scripts/bootstrap.py --help for options.

## Configure and start

Edit [config.yaml](../config.yaml), then run:

~~~bash
./run.sh plan
./run.sh
./run.sh status
~~~

The default configuration uses runtime/configured, four organizations, four peers, four Raft orderers, and three-organization endorsement. The API listens on 127.0.0.1:38080, DNS on 127.0.0.1:38530, and Redis on 127.0.0.1:38679. Startup prints node endpoints, service ports, log paths, and readiness progress.

For another deployment, pass --config PATH to each command. See the [configuration guide](../config/README.md) and [deployment guide](experiment-deployment.md).

## Run a complete workflow

~~~bash
bin/dis-demo -url http://127.0.0.1:38080
bin/dis-sync \
  -redis 127.0.0.1:38679 -check -verify 127.0.0.1:38530
~~~

The demo registers a user and application, registers data, requests Read access, records the owner's approval, and queries the resulting authorization. Each run generates fresh identifiers. The check command verifies the Redis checkpoint and compares both complete authoritative DNS zones with the cached projection. It reads no Fabric history and does not establish catch-up to the channel head. Its cost depends on current records, rather than past transactions. Adjust addresses and paths when using a different configuration.

## Audit committed history

To compare the serving projection with committed history, pause management writes, let the publisher catch up, then run:

~~~bash
bin/dis-audit -fabric-config runtime/configured/fabric/gateway.json \
  -redis 127.0.0.1:38679 -verify 127.0.0.1:38530
~~~

The audit replays valid events from genesis to a captured channel height and compares the resulting state with Redis. Its default timeout is 30 minutes; set -timeout for longer histories. With concurrent writes the two captured boundaries can differ; rerun after writes stop. Startup and DNS benchmark readiness do not run this audit. Pass -ns-address when using a non-default advertised nameserver address.

## Sign and submit a request

This example registers a new user identity with the default deployment. Run it from the repository root. It creates a fresh identity name, request ID, and timestamp on each run and stores local files under runtime/client-example.

~~~bash
mkdir -p runtime/client-example
example_dir=$(mktemp -d "$PWD/runtime/client-example/user.XXXXXX")
bin/dis-cli keygen -out "$example_dir/identity.key" > "$example_dir/public-key.txt"
python3 - "$example_dir" <<'PY'
import json
from pathlib import Path
import sys
import time
import uuid

folder = Path(sys.argv[1])
identity = "user-" + uuid.uuid4().hex + ".uid"
request = {
    "domain": "dis-local",
    "operation": "identity.register",
    "actor": identity,
    "request_id": uuid.uuid4().hex,
    "timestamp": int(time.time()),
    "parameters": {
        "identity_id": identity,
        "public_key": (folder / "public-key.txt").read_text().strip(),
        "kind": "user",
    },
}
(folder / "request.json").write_text(json.dumps(request))
print("Registering", identity)
PY
bin/dis-cli sign -key "$example_dir/identity.key"   -request "$example_dir/request.json" > "$example_dir/signed-request.json"
curl --fail-with-body -H 'Content-Type: application/json'   --data-binary @"$example_dir/signed-request.json"   http://127.0.0.1:38080/legacy/transactions
~~~

A successful response contains the request ID, operation, object ID, and committed result. Keep the generated private key for subsequent requests by this identity. Change the domain and API address when using another deployment. The [API schema](../api/openapi.yaml) defines request fields; [management operations](management-updates.md) provides update parameters. Exact retries return the original result; changed content with the same actor/request ID is rejected.

## Data identifiers and authorization lifecycle

Generate a data identifier before building and signing a data.register request:

~~~bash
bin/dis-cli data-id
~~~

The output is a lowercase UUIDv4 followed by .data. Put this value in parameters.data_id and retain the signed request for retries. The contract rejects readable names, non-v4 UUIDs, invalid variant bits, and duplicate identifiers for new registrations. Store a human-readable name in profile.label. Existing identifiers are not renamed and remain available for lookup and updates.

An authorization.request creates the first record for a data identifier and recipient. Any existing record causes HTTP 409, including pending, rejected, expired, and prior-owner records. The current data owner uses authorization.update to change permissions, status, or expiration. Exact retries of a committed request return the original result without changing the current authorization. Ownership transfer retains existing authorizations and gives their management to the new owner.

The publisher uses committed events for incremental DNS updates. Cold rebuilding streams valid events to a captured block boundary and retains current business objects only. Managed restarts reuse the persistent projection, and reconnection resumes from its block/transaction checkpoint. The launcher uses dis-sync -bootstrap; dis-sync -once explicitly reconstructs and republishes from committed history. Cold rebuilding requires channel history from genesis; its duration grows with that history.

HTTP errors include error, code, and retryable. Both business conflicts and Fabric validation conflicts return 409. Business conflicts use code=conflict and retryable=false. MVCC and phantom-read conflicts use code=ledger_conflict and retryable=true, with Retry-After: 1. Resubmit the signed request after the delay; Fabric evaluates it against the current state. An exact retry of a committed request returns its original result.

Set services.ns_address to the IPv4 address advertised by the authoritative nameserver. The default is 127.0.0.1. This selects the A glue record for ns.uid and ns.data; service listener addresses are configured separately.

This release requires a fresh runtime for ledger schema 4. Keep earlier runtime directories intact and choose a new runtime path in the configuration.

## Stop and restart

~~~bash
./run.sh down
./run.sh
~~~

Certificates, ledger data, Redis persistence, checkpoints, and logs remain in the configured runtime directory. Logs are in fabric/ and services/; remote node logs reside under each worker's runtime directory.

## Verify

Run the commands in [system verification](verification.md). Acceptance scripts take their runtime from DIS_RUNTIME. For the default configuration:

~~~bash
export DIS_RUNTIME="$PWD/runtime/configured"
python3 scripts/acceptance.py --restart --all-gateways
python3 scripts/acceptance-events.py
~~~

These checks submit transactions and restart managed components; use a dedicated test deployment.

## Direct component management

For component-level operations, set DIS_RUNTIME to the configured absolute runtime path, then use scripts/network.py and scripts/services.py. The unified launcher sets this variable automatically. Direct managers without DIS_RUNTIME use runtime/ and their own default ports (API 28080, DNS 28530, Redis 28679).

## Development file backend

~~~bash
bin/dis-api -listen 127.0.0.1:8080 -state runtime/development-state.json -domain dis-local
~~~

Run bin/dis-demo -url http://127.0.0.1:8080 in another terminal. This backend runs the business rules against an atomic local state file.

## Troubleshooting

For occupied ports, select available ports in a new configuration. For a state lock, check the process already using that runtime. For rejected timestamps, regenerate and sign the request. For component exits, inspect fabric/ and services/ logs in the configured runtime before restarting.
