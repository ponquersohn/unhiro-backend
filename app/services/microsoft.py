"""Explicit worker credentials. Never select an ambient fallback."""

import os

from azure import identity

from app.services.credential_resolver import CredentialResolver



def assigned(db, platform_id, name):
    resolver = CredentialResolver(db)
    cred = resolver.get_credential_for_task(platform_id, name)
    manager = resolver.credential_manager
    return {
        **manager.get_decrypted_config(cred.id),
        **manager.get_decrypted_credentials(cred.id),
        "kind": cred.credential_type,
        # Older credentials may still hold a tenant; only the platform's counts.
        "tenant_id": resolver.platform_tenant(platform_id),
    }


def provider(config):
    kind = config["kind"]
    if kind == "msi":
        client = config.get("client_id")
        return (
            identity.ManagedIdentityCredential(client_id=client)
            if client
            else identity.ManagedIdentityCredential()
        )
    tenant = config.get("tenant_id")
    if not tenant:
        raise ValueError("Set the tenant ID on the platform")
    if kind == "azure_cli":
        return identity.AzureCliCredential(tenant_id=tenant)
    client = config.get("client_id")
    if not client:
        raise ValueError("Missing Microsoft client ID")
    if kind == "client_secret":
        return identity.ClientSecretCredential(tenant, client, config["client_secret"])
    if kind == "certificate":
        return identity.CertificateCredential(
            tenant,
            client,
            certificate_data=config["certificate_pem"].encode(),
            password=config.get("password") or None,
        )
    if kind == "workload_identity":
        return identity.WorkloadIdentityCredential(
            tenant_id=tenant,
            client_id=client,
            token_file_path=os.environ["AZURE_FEDERATED_TOKEN_FILE"],
        )
    raise ValueError("Unsupported Microsoft credential")


def linked_tenant(db, linked):
    from app.models.db import Platform

    platform = db.get(Platform, linked)
    if not platform or platform.platform_type != "entraid":
        raise ValueError("Select an Entra platform")
    tenant = (platform.config or {}).get("tenant_id")
    if not tenant:
        raise ValueError("Set the tenant ID on the Entra platform")
    return tenant.lower()
