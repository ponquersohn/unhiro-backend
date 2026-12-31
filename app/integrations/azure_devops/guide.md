## Set up

1. Add and collect the matching Microsoft Entra ID tenant. To see which Azure resources pipelines can reach, also collect the Azure subscriptions.
2. Create a personal access token with the scopes listed above. Or use an app registration, managed identity or workload identity that is a member of the organization and can read the projects.
3. In Unhiro, save it under [Credentials](/settings/credentials).
4. Open [Platforms](/settings/platforms) and add Azure DevOps with the organization name and the projects to read, one per line. The organization and the tenant can't be changed later.
5. Run the collection, then open **Inventory → Azure DevOps** and [CI/CD Access](/reports/cicd-access).

## Good to know

- Unhiro only sends read requests. Values of variables, scripts and connection secrets are never kept.
- A token acts for the whole organization with the rights of its user. The project list limits what Unhiro reads, not what the token can do.
- Replace a token before it expires: add the new one and select it on the platform.
- Empty results can mean that the credential sees nothing. Check coverage.
- A path from a pipeline to Azure shows possible access. It doesn't prove that a run used it.
