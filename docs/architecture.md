# Original architecture and Fabric/DNS reconstruction baseline

The original DIS-reconstruct baseline implements the identity, data, and authorization
management path of the source architecture and connects it to DNS resolution.
The later paper adds discovery as an adjacent service. For the current DIP
implementation, including file-backed discovery and controlled data delivery, see
the [current architecture](../README.md#current-architecture).

![DIA conceptual architecture with the reconstructed components highlighted](images/dia-scope.svg)

The schematic is redrawn from Figure 1 of
[Data Interoperating Architecture (DIA): Decoupling Data and Applications to Give Back Your Data Ownership](https://ieeexplore.ieee.org/document/10197025)
and Figure 4 of
[*Dominate data by yourself: a decentralized scheme for data interoperation when data is decoupled from applications*](https://link.springer.com/article/10.1007/s11280-025-01337-z).
Its simplified layout highlights the components covered by the original reconstruction.
See the [source mapping](dia-mapping.md) for the links between the papers and baseline components.

## Components and workflow

![DIS-reconstruct baseline request, publication, and query paths](images/implementation.svg)

Users and applications sign management requests and submit them to the DIS API. The API forwards requests through Fabric Gateway. Contracts verify signatures, current ownership, and operation parameters. Fabric collects endorsements, orders transactions through Raft, and validates and commits them.

| Component | Responsibility | Code |
|---|---|---|
| API | Submit signed requests and query business records | internal/api, cmd/dis-api |
| Business rules | Identity registration, data updates, authorization requests and decisions | internal/domain |
| Fabric adapter | Gateway submission, queries, and event subscription | internal/fabric |
| Contracts | Load affected records, apply rules, persist changes, emit events | chaincode/dis |
| Publisher | Apply committed events and maintain a recoverable DNS projection | cmd/dis-sync, internal/dns |
| DNS server | Answer identifier queries from Redis records | cmd/dis-coredns, plugin/disredis |

## Ledger organization

Composite keys separate identities, data objects, authorizations, and request receipts. Each pending or decided authorization has one independent (data, recipient) key; the issuer remains a record value. Auxiliary records maintain identifier/index mappings, owner and recipient associations, registration profiles, and transaction information.

Ordinary updates load affected business objects and the actor's request receipt. Transactions return their Fabric transaction ID, and actor-scoped receipts serve exact retries. Business writes do not update a shared publication counter. GetSnapshot contains current business records only. The event consumer counts committed management events to derive the DNS publication sequence.

## Publication and resolution

The publisher loads its persistent Redis projection and follows events from the saved checkpoint. When the cache is absent, it captures a channel height, replays valid DIS events through that block boundary, and then follows later events. Redis transactions update DNS records, cached business objects, and the event checkpoint together. Reconnection resumes at the saved block and transaction. The saved position excludes already applied events. State and position are committed together, so a failed Redis publication is retried from the previous position. Cold rebuilding streams history while retaining current business objects only.

CoreDNS queries Redis by zone and relative name. Identity records expose public keys, data records expose ownership, address, and signature attributes, and authorization records expose status, permissions, and expiration. In this baseline, the external data service holds the original payload and can use these records to authenticate requesters and enforce access when it serves the payload.

A successful API write confirms a valid Fabric commit. DNS publication completes when the corresponding authoritative records are available. Zone-file exports support inspection; the running DNS server reads Redis.

## Deployment

Fabric peers, orderers, and colocated chaincode processes can be placed across machines. The API, publisher, Redis, and CoreDNS run on the controller. [config.yaml](../config.yaml) and [run.sh](../run.sh) provide the deployment entry point. See [configuration](../config/README.md) and [multi-machine deployment](experiment-deployment.md).

Serving readiness loads the persisted checkpoint and current projection, then compares authoritative AXFR answers. It does not replay Fabric history or assert channel-head freshness. dis-audit performs an explicit full-history comparison at a captured height. The event count used for SOA serials is persisted in the checkpoint and reused on ordinary restarts.
