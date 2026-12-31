## Set up

1. Add the matching Microsoft Entra ID tenant first and collect it, with groups and group memberships on. Azure access is matched to its accounts.
2. In Azure, assign the **Reader** role to the app registration or managed identity Unhiro uses. Assign it on the tenant root management group to cover every subscription, or on each subscription you want to collect.
3. In Unhiro, open [Platforms](/settings/platforms), add Microsoft Azure, and select the Entra tenant and the credential.
4. Choose all enabled subscriptions, or enter the ones to collect.
5. Run the collection, then check **Inventory → Microsoft Azure** for coverage.

## Good to know

- Unhiro reads resources, roles, assignments and access policies. It never reads what is inside a vault or a storage account.
- When Reader is assigned on single subscriptions, the management group hierarchy may show as unavailable.
- Eligible access (Privileged Identity Management) needs Microsoft Entra ID P2 or Entra ID Governance. Without it, everything else is still collected.
- Azure may leave out what the credential cannot see, so counts describe what is visible to Unhiro.
