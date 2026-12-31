## Set up

1. In the Microsoft Entra admin center, create an app registration for Unhiro, or choose a managed identity.
2. Give it the Microsoft Graph **application** permissions listed above and grant admin consent. A managed identity has no consent screen, so an administrator assigns the permissions to it directly.
3. In Unhiro, open [Credentials](/settings/credentials) and add the client ID and secret, managed identity or workload identity.
4. Open [Platforms](/settings/platforms), add the tenant and select the credential.
5. Run the collection from the Platforms page. The first one takes longest.

## Good to know

- Only `Directory.Read.All` is required. Microsoft Graph has no narrower application permission that can read delegated consent, and this one covers every other required call.
- Optional permissions matter only when **Collect additional attributes** is on. If one is missing, its fields are left out and the collection continues.
- Azure access through groups is complete only when users, groups and group memberships are all collected here.
- Guests are matched to their home account where Microsoft Graph allows it, and otherwise by email and user principal name.
