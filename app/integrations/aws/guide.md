## Set up

1. Open [Platforms](/settings/platforms), add Amazon Web Services, and choose under **Collection** whether to read one account, a list or an organization.
2. Under **Connect**, run the commands shown. For one account they create a read-only user. For an organization they create a user that can only use a read-only role, and a CloudFormation StackSet that creates this role in every account.
3. Enter the access key and choose **Test connection**. It names missing permissions, and warns when the key could read contents.
4. Save, then run the collection.

## Good to know

- Unhiro reads IAM, organization policies, secrets (never their value) and KMS keys, and works out who can use them and which policy statement decides it.
- `iam:GenerateCredentialReport` is the only call that is not a pure read: AWS prepares a report of passwords and keys.
- A StackSet needs trusted access for CloudFormation in AWS Organizations, and leaves out the management account.
- For an organization, the key belongs to the management account or a delegated administrator account.
- New accounts of an organization are included in the next collection.
- One account or region that fails doesn't stop the others. See **Coverage** in the AWS inventory.
