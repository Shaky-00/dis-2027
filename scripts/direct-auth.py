"""Prepare local keys and exercise direct authorization through the DIS HTTP API."""

import argparse
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
from uuid import uuid4


SOURCE = "registry.dev.example"
ISSUER = "identity.dev.example"
SERVICE = "dis.localhost"
DOMAIN = "dis-local"
CONTROL = "https://registry.dev.example/control/alice"
HTTP_DEMO_DOI = "sample-http.data.dev.example"


def cli(args, command, key, payload=None):
    invocation = [str(args.cli), command]
    if command == "keygen":
        invocation.extend(["-out", str(key)])
    else:
        input_flag = "-claim" if command == "issue-subject-proof" else "-request"
        invocation.extend(["-key", str(key), input_flag, "/dev/stdin"])
    return subprocess.check_output(
        invocation, input=json.dumps(payload) if payload is not None else None, text=True
    ).strip()


def setup(args):
    args.directory.mkdir(parents=True, mode=0o700, exist_ok=False)
    (args.directory / "resources").mkdir(mode=0o700)
    clients = {}
    for name in (("alice", "bob", "carol") if args.delegation else ("alice", "bob")):
        public = cli(args, "keygen", args.directory / (name + ".key"))
        suffix = sha256((DOMAIN + "\n" + public).encode()).hexdigest()[:32]
        clients[name] = {"doi": f"subject-{suffix}.uid", "public_key": public}
    issuer_key = cli(args, "keygen", args.directory / "issuer.key")
    direct = {
        "reference_base": args.base,
        "signing_basis_ref": "https://registry.dev.example/mandates/dis",
        "issuers": {ISSUER: {"public_key": issuer_key, "sources": {SOURCE: ["account"]}}},
    }
    resource = {
        "data_zone": "data.dev.example",
        "bindings": {CONTROL: {
            "actor": clients["alice"]["doi"],
            "public_key": clients["alice"]["public_key"],
            "source_system": SOURCE,
            "id_schemes": ["catalog-id"],
        }},
    }
    if args.http_source:
        resource["bindings"][CONTROL]["data_doi"] = HTTP_DEMO_DOI
        source = {"base_url": args.http_source, "timeout_ms": 2000, "objects": {HTTP_DEMO_DOI: "00123"}}
        (args.directory / "http-resources.json").write_text(json.dumps(source, indent=2) + "\n")
    for name, value in (("clients", clients), ("direct-policy", direct), ("resource-policy", resource)):
        (args.directory / (name + ".json")).write_text(json.dumps(value, indent=2) + "\n")
    print(f"Generated development keys and policies in {args.directory}")


def run(args):
    clients = json.loads((args.directory / "clients.json").read_text())
    tag = uuid4().hex[:10]

    def sign(client, op, request_id, params, actor=None):
        return json.loads(cli(args, "sign", args.directory / (client + ".key"), {
            "domain": DOMAIN, "actor": actor or clients[client]["doi"], "operation": op,
            "request_id": request_id, "timestamp": int(time.time()), "parameters": params,
        }))

    def call(client, target, name, op, params, expected, body=None, delivery=False, request_id=None):
        request_id = request_id or f"{tag}-{name}"
        signed = sign(client, op, request_id, params)
        headers = {"DIS-" + field.title(): str(signed[field])
                   for field in ("domain", "actor", "timestamp", "signature")}
        if body is None:
            headers["DIP-Request-ID"] = request_id
            raw = None
        else:
            headers["Content-Type"] = "application/json"
            raw = json.dumps({"Request_ID": request_id, **body}).encode()
        target = args.base + target if target.startswith("/") else target
        if not target.startswith(args.base + "/"):
            raise ValueError("The demo only follows references on its configured origin")
        try:
            response = urlopen(Request(target, headers=headers, data=raw), timeout=5)
        except HTTPError as error:
            response = error
        with response:
            payload = response.read()
            result = json.loads(payload)
            matches = response.status in expected and response.headers["DIP-Request-ID"] == request_id
            released = delivery and response.status == 200
            if not matches or (not released and result.get("Request_ID") != request_id):
                raise RuntimeError(f"{name}: HTTP {response.status}: {result}")
            if released:
                headers = {key: response.headers[key] for key in (
                    "DIP-Request-ID", "DIP-Execution", "DIP-Execution-State", "DIP-Receipt", "DIP-Delivery-State"
                )}
                if (headers["DIP-Execution-State"], headers["DIP-Delivery-State"]) != ("succeeded", "released") or not (
                    headers["DIP-Execution"] and headers["DIP-Receipt"]
                ):
                    raise RuntimeError(f"{name}: delivery headers missing: {headers}")
                print(f"{name}: HTTP 200 {response.headers['Content-Type']} {payload.decode()} {json.dumps(headers)}")
            elif delivery:
                if (any(response.headers.get(key) for key in ("DIP-Receipt", "DIP-Delivery-State", "DIP-Execution")) or
                    response.headers.get_content_type() != "application/problem+json"
                ):
                    raise RuntimeError(f"{name}: denied response carries delivery metadata")
                print(f"{name}: HTTP {response.status} {response.headers['Content-Type']} {payload.decode().strip()}")
            elif name in {"apply", "forbidden", "revoke"}:
                print(f"{name}: HTTP {response.status} {json.dumps(result, ensure_ascii=False)}")
            if response.status in (201, 202):
                ref = next((result[key] for key in ("Policy_Ref", "Change_Ref", "Grant_Ref", "Application_Ref", "Association_Ref") if key in result), None)
                if ref is not None and ref != response.headers["Location"]:
                    raise RuntimeError(f"{name}: receipt does not match Location")
            return result

    def lookup(reference, name, op, client="bob"):
        record_id = urlsplit(reference).path.rsplit("/", 1)[-1]
        return call(client, reference, name, op, {"record_id": record_id}, (200,))

    outage_input = args.directory / "http-outage-check.json"
    policy_input = args.directory / "policy-outage-check.json"
    delegation_input = args.directory / "delegation-check.json"
    if args.action == "check-delegation-restart":
        check = json.loads(delegation_input.read_text())
        check_delegation_removal(call, lookup, check)
        return
    if args.action == "check-source-down":
        read = json.loads(outage_input.read_text())
        grant = lookup(read["Grant_Ref"], "outage-grant", "dip.grant.get")
        if grant["Grant_State"] != "active":
            raise RuntimeError("the outage check needs an active grant")
        error = call("bob", "/data-access", "source-down", "dip.data.access", {"data_access": read}, (503,), read, delivery=True)
        if error["Error_Code"] != "status_unavailable" or error["detail"] != "The configured HTTP source is unavailable.":
            raise RuntimeError(f"unexpected upstream error: {error}")
        return

    if args.action == "check-opa-down":
        check = json.loads(policy_input.read_text())
        decision, read = check["decision"], check["read"]
        error = call("alice", "/authorization-decisions", "opa-down", "dip.authorization.decide",
                     {"decision": decision}, (503,), decision)
        if error.get("Error_Code") != "status_unavailable" or "Grant_Ref" in error:
            raise RuntimeError(f"invalid OPA outage response: {error}")
        print("opa-down: HTTP 503", json.dumps(error))
        grant = lookup(read["Grant_Ref"], "earlier-grant", "dip.grant.get")
        if grant["Grant_State"] != "active" or grant["Grant_Record"]["Scope"] != {"Actions": ["read"], "Fields": ["label"]}:
            raise RuntimeError("the earlier grant changed during the OPA outage")
        visible = call("bob", "/data-access", "earlier-grant-while-opa-down", "dip.data.access",
                       {"data_access": read}, (200,), read, delivery=True)
        if visible != {"label": "Approved sample"}:
            raise RuntimeError(f"unexpected projection during OPA outage: {visible}")
        return

    http_backed = (args.directory / "http-resources.json").is_file()
    path = "/subject-associations"
    for name, client in clients.items():
        source = {"Source_System": SOURCE, "ID_Scheme": "account", "Native_ID": name}
        claim = {
            "Domain": DOMAIN, "Audience": SERVICE, "Source_Issuer_DOI": ISSUER,
            "Subject_DOI": client["doi"], "Subject_Public_Key": client["public_key"],
            "Valid_Until": (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat(timespec="seconds"),
            **source,
        }
        proof = cli(args, "issue-subject-proof", args.directory / "issuer.key", claim)
        association = {**source, "Identity_Proof": {"Proof_Format": "dis-ed25519-source-v1", "Proof_Value": proof}}
        response = call(name, path, "associate-" + name, "dip.subject.associate",
                        {"subject_association": association}, (200, 201), association)
        if response["Subject_DOI"] != client["doi"]:
            raise RuntimeError("unexpected associated subject")

    resource = {"Control_Basis_Ref": CONTROL, "Source_System": SOURCE,
                "Descriptor": {"Object_Type": "dataset", "Label": "Direct authorization demo", "Data_Actions": ["read"]}}
    if args.policy_ref:
        resource["Descriptor"]["Field_Descriptions"] = {"internal_note": "private-needle-824"}
    registration = {"Resource_Action": "register", **resource}
    registration_params = {"resource": resource}
    if http_backed:
        registration["Data_DOI"] = HTTP_DEMO_DOI
        registration_params["data_id"] = HTTP_DEMO_DOI
    registered = call("alice", "/resource-changes", "register", "resource.register",
                      registration_params, (201,), registration)
    doi = registered["Data_DOI"]
    if not http_backed:
        with (args.directory / "resources" / f"{doi}.json").open("x") as object_file:
            content = {"label": "Approved sample", "internal_notes": "fixture not authorized for release"}
            if args.action == "run-delegation":
                content = {"label": "Approved sample", "category": "Reference"}
            json.dump(content, object_file)
    publication = {"Control_Basis_Ref": CONTROL, "Expected_Revision": registered["Revision"],
                   "Visibility": {"Mode": "restricted", "Audience": [clients["bob"]["doi"]],
                                  "Descriptor_Fields": ["Object_Type", "Label"]}}
    call("alice", "/resource-changes", "publish", "resource.publish", {"data_id": doi, "resource": publication},
         (200,), {"Resource_Action": "publish", "Data_DOI": doi, **publication})

    if args.action == "run-delegation":
        run_delegation(call, lookup, clients, doi, tag, delegation_input)
        return

    if args.policy_ref:
        public = {"Search_Range": "data.dev.example", "Data_Description": "Direct authorization demo",
                  "Filters": {"Object_Type": "dataset"}}
        private = {"Search_Range": "data.dev.example", "Data_Description": "private-needle-824"}
        found = call("bob", "/resource-search", "search-public", "resource.search", {"search": public}, (200,), public)
        hidden = call("bob", "/resource-search", "search-private", "resource.search", {"search": private}, (200,), private)
        if ([c["Data_DOI"] for c in found["Candidates"]] != [doi] or
            not found["Candidates"][0]["Match_Basis"] or hidden["Candidates"] != []):
            raise RuntimeError("the search result did not respect the published descriptor")
        print("search-public: HTTP 200", json.dumps(found))
        print("search-private: HTTP 200", json.dumps(hidden))

        update = {"Data_DOI": doi, "Management_Basis_Ref": CONTROL, "Rule_Ref": args.policy_ref,
                  "Effective_At": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        applied = call("alice", "/policy-changes", "apply-rule", "dip.policy.change", {"policy_change": update}, (201,), update)
        if applied["Policy_State"] != "applied" or not applied["Policy_Ref"]:
            raise RuntimeError(f"rule did not apply: {applied}")
        print("apply-rule: HTTP 201", json.dumps(applied))

    participant = clients["bob"]["doi"]
    application = {"Data_DOI": doi, "DU_DOI": participant, "Executor_DOI": participant,
                   "Recipient_DOI": participant, "Scope": {"Actions": ["read"], "Fields": ["label"]},
                   "Use_Context": {"Use_Purpose": "review", "Task_ID": tag},
                   "Valid_Until": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(timespec="seconds")}
    pending = call("bob", "/authorization-requests", "apply", "dip.application.request",
                   {"application": application}, (202,), application)
    app_ref = pending["Application_Ref"]
    approval = {"Decision": "approve", "Decision_Basis_Ref": CONTROL,
                "Application_Ref": app_ref, "Grant_Spec": application}
    decision = "/authorization-decisions"
    rejected = call("bob", decision, "forbidden", "dip.authorization.decide", {"decision": approval}, (403,), approval)
    if rejected["Error_Code"] != "scope_denied":
        raise RuntimeError("B did not receive the expected authorization error")
    approved = call("alice", decision, "approve", "dip.authorization.decide", {"decision": approval}, (201,), approval)

    app = lookup(app_ref, "application", "dip.application.get")
    grant = lookup(app["Grant_Ref"], "grant", "dip.grant.get")
    if (pending["Application_State"], app["Application_State"], grant["Grant_State"]) != ("pending", "approved", "active"):
        raise RuntimeError("unexpected application or grant state")
    if grant["Grant_Ref"] != approved["Grant_Ref"] or grant["Status_Source"] != grant["Grant_Ref"]:
        raise RuntimeError("unexpected authoritative grant reference")

    read = {"Data_DOI": doi, "Data_Action": "read", "Executor_DOI": participant,
            "Recipient_DOI": participant, "Grant_Ref": grant["Grant_Ref"], "Use_Context": application["Use_Context"]}
    visible = call("bob", "/data-access", "read", "dip.data.access", {"data_access": read}, (200,), read, delivery=True)
    if visible != {"label": "Approved sample"}:
        raise RuntimeError(f"unexpected field projection: {visible}")

    if args.policy_ref:
        print("policy-approval: HTTP 201", json.dumps(approved))
        direct = {"Decision": "approve", "Decision_Basis_Ref": CONTROL, "Grant_Spec": application}
        allowed = call("alice", decision, "policy-direct-allowed", "dip.authorization.decide", {"decision": direct}, (201,), direct)
        print("policy-direct-allowed: HTTP 201", json.dumps(allowed))
        extra = {**direct, "Grant_Spec": {**application, "Scope": {"Actions": ["read"], "Fields": ["label", "internal_note"]}}}
        denied = call("alice", decision, "policy-direct-denied", "dip.authorization.decide", {"decision": extra}, (403,), extra)
        if denied["Error_Code"] != "scope_denied" or "Grant_Ref" in denied:
            raise RuntimeError(f"out-of-scope rule decision: {denied}")
        print("policy-direct-denied: HTTP 403", json.dumps(denied))
        policy_input.write_text(json.dumps({"decision": direct, "read": read}) + "\n")
        return

    revoke = {"Change_Action": "revoke", "Grant_Ref": grant["Grant_Ref"], "Decision_Basis_Ref": CONTROL,
              "Effective_At": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    change = call("alice", "/grant-state-changes", "revoke", "dip.grant.change", {"grant_change": revoke}, (201,), revoke)
    observed = lookup(change["Change_Ref"], "change", "dip.grant-change.get")
    revoked = lookup(grant["Grant_Ref"], "revoked", "dip.grant.get")
    if observed["Change_State"] != "effective" or revoked["Grant_State"] != "revoked" or (
        observed["Effective_At"] != revoked["Effective_At"] or observed["Grant_Ref"] != grant["Grant_Ref"]
    ):
        raise RuntimeError("the change and grant did not agree on effective revocation")
    print(f"queried-change: HTTP 200 {observed['Change_State']}, queried-grant: HTTP 200 {revoked['Grant_State']}")
    # Replay the original read Request_ID and signed business fields. Each release must recheck the grant.
    denied = call("bob", "/data-access", "read", "dip.data.access", {"data_access": read}, (403,), read, delivery=True)
    if denied["Error_Code"] != "grant_revoked" or {"label", "internal_note", "internal_notes"} & denied.keys():
        raise RuntimeError(f"revocation failed to block a new release: {denied}")

    if http_backed:
        direct = {"Decision": "approve", "Decision_Basis_Ref": CONTROL, "Grant_Spec": application}
        outage_grant = call("alice", decision, "outage-approve", "dip.authorization.decide", {"decision": direct}, (201,), direct)
        outage_input.write_text(json.dumps({**read, "Grant_Ref": outage_grant["Grant_Ref"]}) + "\n")

    legacy_id = f"legacy-{tag}.uid"
    legacy_signed = sign("bob", "identity.register", f"{tag}-legacy",
                         {"identity_id": legacy_id, "kind": "user", "public_key": clients["bob"]["public_key"]},
                         actor=legacy_id)
    legacy_receipt = None
    for prefix in ("/legacy", "/v1"):
        target = args.base + prefix + "/transactions"
        request = Request(target, data=json.dumps(legacy_signed).encode(), headers={"Content-Type": "application/json"})
        with urlopen(request, timeout=5) as response:
            result = json.load(response)
            if response.status != 200 or response.geturl() != target or result["object_id"] != legacy_id:
                raise RuntimeError(f"legacy transaction failed through {prefix}")
            if legacy_receipt is not None and result != legacy_receipt:
                raise RuntimeError("the legacy prefixes returned different transaction receipts")
            legacy_receipt = result
        target = args.base + prefix + "/identities/" + participant
        with urlopen(target, timeout=5) as response:
            if response.status != 200 or response.geturl() != target or json.load(response)["id"] != participant:
                raise RuntimeError(f"legacy query failed through {prefix}")
        print(f"{prefix} signed transaction and identity lookup: HTTP 200")


def check_delegation_removal(call, lookup, check):
    parent, child = check["parent_read"], check["child_read"]
    parent_state = lookup(parent["Grant_Ref"], "parent-state", "dip.grant.get")
    child_state = lookup(child["Grant_Ref"], "child-state", "dip.grant.get", "carol")
    assert parent_state["Grant_State"] == "active" and child_state["Grant_State"] == "active"
    assert child_state["Status_Source"] == child["Grant_Ref"] and child_state["As_Of"]
    assert child_state["Effective_At"] == check["child_effective_at"] and "Effective_Scope" not in child_state
    application = lookup(check["application_ref"], "parent-application-state", "dip.application.get")
    assert application["Grant_Ref"] == parent_state["Grant_Ref"] and application["Grant_State"] == parent_state["Grant_State"]
    parent_result = call("bob", "/data-access", "parent-after-narrow", "dip.data.access",
                         {"data_access": parent}, (200,), parent, delivery=True)
    assert parent_result == {"label": "Approved sample", "category": "Reference"}
    denied = call("carol", "/data-access", "child-replay", "dip.data.access", {"data_access": child},
                  (403,), child, delivery=True, request_id=check["child_request_id"])
    assert denied["Error_Code"] == "scope_denied" and not ({"label", "category"} & denied.keys())
    print("O09 after narrowing:", json.dumps({
        "parent": parent_state["Grant_State"], "parent_via_application": application["Grant_State"],
        "child": child_state["Grant_State"], "child_status_source": child_state["Status_Source"],
        "child_as_of": child_state["As_Of"], "child_effective_at": child_state["Effective_At"],
    }))


def run_delegation(call, lookup, clients, doi, tag, check_path):
    b, c = clients["bob"]["doi"], clients["carol"]["doi"]
    label_ref = "https://policy.dev.example/dis/labels/v1"
    delegation_ref = "https://policy.dev.example/dis/delegation/v1"
    now = datetime.now(timezone.utc)
    until = (now + timedelta(hours=1)).isoformat(timespec="seconds")
    effective = now.isoformat(timespec="seconds")
    context = {"Use_Purpose": "review", "Task_ID": tag}
    direct = {"Actions": ["read"], "Fields": ["label", "category"]}
    onward = {"Actions": ["read"], "Fields": ["label"], "Executors": [c], "Recipients": [c]}
    application = {"Data_DOI": doi, "DU_DOI": b, "Executor_DOI": b, "Recipient_DOI": b,
                   "Scope": direct, "Delegable_Scope": onward, "Use_Context": context, "Valid_Until": until}
    decision = {"Decision": "approve", "Decision_Basis_Ref": CONTROL, "Grant_Spec": application}

    def apply_policy(name, rule_ref):
        body = {"Data_DOI": doi, "Management_Basis_Ref": CONTROL, "Effective_At": effective, "Rule_Ref": rule_ref}
        return call("alice", "/policy-changes", name, "dip.policy.change", {"policy_change": body}, (201,), body)

    apply_policy("legacy-rule", label_ref)
    with_delegation = {**decision, "Grant_Spec": {**application, "Scope": {"Actions": ["read"], "Fields": ["label"]}}}
    failed = call("alice", "/authorization-decisions", "legacy-rule-rejects-delegation", "dip.authorization.decide",
                  {"decision": with_delegation}, (403,), with_delegation)
    assert failed["Error_Code"] == "scope_denied"
    print("Original label-only OPA rule with a proposed Delegable_Scope: HTTP 403")

    assignment = apply_policy("delegating-rule", delegation_ref)
    requested = call("bob", "/authorization-requests", "apply-parent", "dip.application.request",
                     {"application": application}, (202,), application)
    approve = {**decision, "Application_Ref": requested["Application_Ref"]}
    granted = call("alice", "/authorization-decisions", "approve-parent", "dip.authorization.decide",
                   {"decision": approve}, (201,), approve)
    parent = granted["Grant_Ref"]
    apply_policy("replace-after-parent-issued", label_ref)
    historical = lookup(parent, "parent-provenance", "dip.grant.get", "alice")["Grant_Record"]
    assert historical["Policy_Ref"] == assignment["Policy_Ref"] and historical["Rule_Ref"] == delegation_ref
    view = lookup(parent, "parent-holder-view", "dip.grant.get")["Grant_Record"]
    assert "Rule_Ref" not in view and "Policy_Ref" not in view
    print("O08 parent: HTTP 201; O09 controller still sees original Rule_Ref", historical["Rule_Ref"])

    def data_request(holder, ref):
        return {"Data_DOI": doi, "Data_Action": "read", "Executor_DOI": holder, "Recipient_DOI": holder,
                "Grant_Ref": ref, "Use_Context": context}

    parent_read = data_request(b, parent)
    own = call("bob", "/data-access", "parent-read", "dip.data.access",
               {"data_access": parent_read}, (200,), parent_read, delivery=True)
    assert own == {"label": "Approved sample", "category": "Reference"}
    delegation = {"Parent_Grant_Ref": parent, "Decision_Basis_Ref": parent, "DU_DOI": c,
                  "Scope": {"Actions": ["read"], "Fields": ["label"]}, "Use_Context": context, "Valid_Until": until}
    child = call("bob", "/delegations", "delegate-label", "dip.grant.delegate",
                 {"delegation": delegation}, (201,), delegation)
    assert child["Grant_Record"]["Parent_Grant_Ref"] == parent and child["Grant_Record"]["Decider_DOI"] == b
    print("O11 label: HTTP 201", child["Grant_Ref"])
    extra = {**delegation, "Scope": {"Actions": ["read"], "Fields": ["category"]}}
    denied = call("bob", "/delegations", "delegate-category", "dip.grant.delegate", {"delegation": extra}, (403,), extra)
    assert denied["Error_Code"] == "scope_denied" and "Grant_Ref" not in denied
    print("O11 category: HTTP 403 scope_denied")
    child_ref = child["Grant_Ref"]
    before = lookup(child_ref, "child-before-narrow", "dip.grant.get", "carol")
    assert before["Grant_State"] == "active" and before["Status_Source"] == child_ref and before["As_Of"]
    assert before["Effective_Scope"]["Fields"] == ["label"]
    print("O09 before narrowing:", json.dumps({key: before[key] for key in
          ("Grant_State", "Status_Source", "As_Of", "Effective_At")}))
    repeated = {**delegation, "Parent_Grant_Ref": child_ref, "Decision_Basis_Ref": child_ref, "DU_DOI": b}
    denied = call("carol", "/delegations", "further-delegation", "dip.grant.delegate",
                  {"delegation": repeated}, (403,), repeated)
    assert denied["Error_Code"] == "scope_denied"
    child_read = data_request(c, child_ref)
    child_id = tag + "-child-read"
    visible = call("carol", "/data-access", "child-read", "dip.data.access",
                   {"data_access": child_read}, (200,), child_read, delivery=True, request_id=child_id)
    assert visible == {"label": "Approved sample"}

    narrowed = {"Grant_Ref": parent, "Change_Action": "narrow", "Decision_Basis_Ref": CONTROL,
                "Effective_At": effective, "Delegable_Scope": {"Actions": []}}
    changed = call("alice", "/grant-state-changes", "remove-delegation", "dip.grant.change",
                   {"grant_change": narrowed}, (201,), narrowed)
    assert changed["Change_State"] == "effective"
    print("O12 remove delegation only: HTTP 201", changed["Change_Ref"])
    check = {"parent_read": parent_read, "child_read": child_read, "child_request_id": child_id,
             "application_ref": requested["Application_Ref"], "child_effective_at": before["Effective_At"]}
    check_delegation_removal(call, lookup, check)
    check_path.write_text(json.dumps(check) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("setup", "run", "check-source-down", "check-opa-down",
                                           "run-delegation", "check-delegation-restart"))
    parser.add_argument("--cli", type=Path, default=Path("runtime/direct/bin/dis-cli"))
    parser.add_argument("--directory", type=Path, default=Path("runtime/direct/dev"))
    parser.add_argument("--base", default="http://127.0.0.1:8080")
    parser.add_argument("--http-source", help="HTTP resource origin used when generating an HTTP-backed demo with setup")
    parser.add_argument("--policy-ref", help="Trusted rule reference selected by the policy demo")
    parser.add_argument("--delegation", action="store_true", help="Generate three independent identities during setup")
    args = parser.parse_args()
    if args.http_source and args.action != "setup":
        parser.error("--http-source is only used with setup")
    if args.policy_ref and args.action != "run":
        parser.error("--policy-ref is only used with run")
    if args.delegation and (args.action != "setup" or args.http_source):
        parser.error("--delegation is for file-backed setup")
    (setup if args.action == "setup" else run)(args)
