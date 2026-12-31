"""Secrets Manager. The description of each secret, never its value."""

from .base import Capability, Column, Item, Need, Reader, ResourceType

DEFAULT_KEY = "alias/aws/secretsmanager"


def _key_arn(reader: Reader, key: str) -> str:
    """The key behind an ID or alias. An unknown one keeps its given name."""
    if ":key/" in key:
        return key
    found, _ = reader.optional(
        "kms:DescribeKey", lambda: reader.client("kms").describe_key(KeyId=key), missing=("NotFoundException",))
    if found:
        return found["KeyMetadata"]["Arn"]
    if key.startswith("arn:"):
        return key
    name = key if key.startswith("alias/") else f"key/{key}"
    return f"arn:{reader.partition}:kms:{reader.region}:{reader.account_id}:{name}"


def read(reader: Reader):
    found = list(reader.pages("secretsmanager", "list_secrets", "SecretList"))
    names = sorted({s.get("KmsKeyId") or DEFAULT_KEY for s in found})
    keys = dict(zip(names, reader.map(lambda k: _key_arn(reader, k), names)))
    client = reader.client("secretsmanager")

    def item(secret):
        policy, readable = reader.optional(
            "secretsmanager:GetResourcePolicy", lambda: client.get_resource_policy(SecretId=secret["ARN"]),
            missing=("ResourceNotFoundException",))
        return Item(
            arn=secret["ARN"], name=secret["Name"], tags={t["Key"]: t["Value"] for t in secret.get("Tags") or ()},
            fields={
                "description": secret.get("Description"), "created_at": secret.get("CreatedDate"),
                "last_changed": secret.get("LastChangedDate"), "last_accessed": secret.get("LastAccessedDate"),
                "last_rotated": secret.get("LastRotatedDate"), "rotation_enabled": bool(secret.get("RotationEnabled")),
                "owning_service": secret.get("OwningService"), "primary_region": secret.get("PrimaryRegion"),
            },
            policy=(policy or {}).get("ResourcePolicy"), policy_unreadable=not readable,
            links=[("ENCRYPTED_BY", keys[secret.get("KmsKeyId") or DEFAULT_KEY])],
        )

    return reader.map(item, found)


SECRET = ResourceType(
    key="secret", label="AWSSecret", title="Secrets", singular="Secret", icon="key-round",
    permissions=("secretsmanager:ListSecrets", "secretsmanager:GetResourcePolicy", "kms:DescribeKey"),
    read=read,
    relations=("ENCRYPTED_BY",),
    capabilities=(
        Capability("read_secret", "can read the secret", "secretsmanager:GetSecretValue", needs=(
            Need("ENCRYPTED_BY", "kms:Decrypt", lambda s: {
                "kms:ViaService": f"secretsmanager.{s['region']}.amazonaws.com",
                "kms:EncryptionContext:SecretARN": s["arn"], "kms:EncryptionContextKeys": ["SecretARN", "SecretVersionId"],
            }),
        )),
        Capability("write_secret", "can change the secret value", "secretsmanager:PutSecretValue"),
        Capability("change_secret_policy", "can change the secret policy", "secretsmanager:PutResourcePolicy"),
    ),
    columns=(Column("rotation_enabled", "Rotated", "boolean"), Column("last_changed", "Last changed", "date"),
             Column("last_accessed", "Last read", "date"), Column("description", "Description")),
    contents=("secretsmanager:GetSecretValue", "secretsmanager:BatchGetSecretValue"),
)

