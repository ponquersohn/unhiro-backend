"""KMS keys: their policies and grants, which decide who can decrypt."""

from collections import defaultdict

from .base import Capability, Column, Item, Reader, ResourceType


def read(reader: Reader):
    client = reader.client("kms")
    aliases = defaultdict(list)
    for alias in reader.pages("kms", "list_aliases", "Aliases"):
        if alias.get("TargetKeyId"):
            aliases[alias["TargetKeyId"]].append(alias["AliasName"])

    def item(key):
        arn = key["KeyArn"]
        described, _ = reader.optional("kms:DescribeKey", lambda: client.describe_key(KeyId=arn))
        about = (described or {}).get("KeyMetadata", {})
        customer = about.get("KeyManager", "CUSTOMER") == "CUSTOMER"
        policy, readable = reader.optional(
            "kms:GetKeyPolicy", lambda: client.get_key_policy(KeyId=arn, PolicyName="default"))
        tags, grants = [], []
        if customer:
            tags, _ = reader.optional(
                "kms:ListResourceTags", lambda: list(reader.pages("kms", "list_resource_tags", "Tags", KeyId=arn)))
            grants, _ = reader.optional(
                "kms:ListGrants", lambda: list(reader.pages("kms", "list_grants", "Grants", KeyId=arn)))
        names = sorted(aliases.get(key["KeyId"], ()))
        return Item(
            arn=arn, name=names[0].removeprefix("alias/") if names else key["KeyId"],
            tags=None if tags is None else {t["TagKey"]: t["TagValue"] for t in tags},
            fields={
                "aliases": names, "description": about.get("Description"), "created_at": about.get("CreationDate"),
                "manager": about.get("KeyManager"), "state": about.get("KeyState"), "usage": about.get("KeyUsage"),
                "origin": about.get("Origin"), "multi_region": bool(about.get("MultiRegion")),
            },
            policy=(policy or {}).get("Policy"), policy_unreadable=not readable,
            grants=[{
                "id": g["GrantId"], "grantee": g["GranteePrincipal"], "operations": g.get("Operations", []),
                "constraint": {k: v for c in (g.get("Constraints") or {}).values() for k, v in c.items()},
            } for g in grants or () if g.get("GranteePrincipal")],
        )

    return reader.map(item, list(reader.pages("kms", "list_keys", "Keys")))


KMS_KEY = ResourceType(
    key="kms-key", label="AWSKMSKey", title="KMS keys", singular="KMS key", icon="lock-keyhole",
    permissions=("kms:ListKeys", "kms:ListAliases", "kms:DescribeKey", "kms:GetKeyPolicy", "kms:ListGrants",
                 "kms:ListResourceTags"),
    read=read, closed=True,
    capabilities=(Capability("decrypt", "can decrypt with the key", "kms:Decrypt"),
                  Capability("sign", "can sign with the key", "kms:Sign"),
                  Capability("change_key_policy", "can change who may use the key", "kms:PutKeyPolicy")),
    columns=(Column("manager", "Managed by"), Column("state", "State"), Column("usage", "Usage"),
             Column("description", "Description")),
    contents=("kms:Decrypt",),
)
