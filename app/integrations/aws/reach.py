"""Translate AWS policy decisions into shared access relationships."""

from . import access
from .policy import NO, decide
from .resources import TYPES

CAPABILITIES = {
    "assume_role": "CAN_ACT_AS",
    "change_role_trust": "CAN_MANAGE_ACCESS",
    "read_secret": "CAN_READ",
    "write_secret": "CAN_WRITE",
    "change_secret_policy": "CAN_MANAGE_ACCESS",
    "change_key_policy": "CAN_MANAGE_ACCESS",
    "decrypt": "CAN_READ",
    "sign": "CAN_USE_SIGNING_KEY",
}
STATUS = {"allowed": "Confirmed", "potential": "Potential", "unknown": "Unknown"}


def supports(anchor, outgoing):
    node = anchor["properties"]
    kind = node.get("object_type")
    return (
        "AWSObject" in anchor["labels"]
        and node.get("account_id")
        and (kind in ("role", "user") if outgoing else kind == "role" or kind in TYPES)
    )


def entries(neo, platform, node, outgoing, result):
    if outgoing:
        page = access.reach_of(neo, platform, node, include_trust=True)
        if page["scan_limited"] or any(page[key + "_total"] > len(page[key]) for key in ("roles", "resources")):
            result.limit()
        for item in page["resources"]:
            if item["capability"] in CAPABILITIES:
                yield item["capability"], item, page["limits_known"]
        for item in page["roles"]:
            yield "assume_role", item, page["limits_known"]
        return

    key = ("aws", platform)
    if key not in result.cache:
        result.cache[key] = access.Loader(neo, platform)
    loader = result.cache[key]
    if node["object_type"] == "role":
        account = node["account_id"]
        engine = access.Access.of_account(loader, account, [node])
        known = loader.scope(account).limits_known
        for arn, decision in engine.assumers(node).items():
            yield "assume_role", access._entry(engine.directory.nodes[arn], decision), known
        for arn, identity in engine.directory.identities.items():
            if identity.account_id == account:
                decision = decide(identity, "iam:UpdateAssumeRolePolicy", access._on(node["arn"], account))
                if decision.answer is not NO:
                    yield "change_role_trust", access._entry(engine.directory.nodes[arn], decision), known
        return

    for cap in TYPES[node["object_type"]].capabilities:
        if cap.key not in CAPABILITIES or not access.applicable(node, cap):
            continue
        if not result.filters.accepts(CAPABILITIES[cap.key], f"aws.{cap.key}", result.filters.certainty):
            continue
        page = access.who_can(neo, platform, node, cap.key, loader=loader)
        if page["limited"]:
            result.limit()
        for opening in page["openings"] + page["trusted"]:
            result.openings.append(dict(capability=cap.title, **opening))
        for item in page["entries"]:
            yield cap.key, item, page["limits_known"]


def evaluate(neo, anchor, outgoing, result):
    node = anchor["properties"]
    platform = node["source_platform_id"]
    decisions = list(entries(neo, platform, node, outgoing, result))
    if not decisions:
        return
    rows = neo.execute_query(
        """
        UNWIND $ids AS id
        MATCH (n:AWSObject {source_platform_id:$p, object_id:id})
        OPTIONAL MATCH (a:AWSAccount {source_platform_id:$p, account_id:n.account_id})
        RETURN id, elementId(n) AS eid, labels(n) AS labels, a.limits_known AS known,
            n {.object_id, .source_platform_id, .object_type, .name, .arn, .risk_level} AS properties
    """,
        {"p": platform, "ids": sorted({e["object_id"] for _, e, _ in decisions})},
    )
    others = {r["id"]: r for r in rows}
    for capability, item, known in decisions:
        other = others.get(item["object_id"])
        if not other:
            result.limit()
            continue
        status = STATUS[item["result"]]
        if not known or other["known"] is False:
            status = "Unknown"
            result.warnings.add("Organization policy coverage is incomplete.")
        target = item if outgoing else node
        result.add(
            "aws",
            capability,
            {"element_id": other["eid"], "labels": other["labels"], "properties": other["properties"]},
            status,
            item["action"],
            target["arn"],
            principal=node["arn"] if outgoing else item["arn"],
            principal_platform_id=platform,
            target_platform_id=platform,
            decision=item,
        )
