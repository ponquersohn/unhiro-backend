## Set up

1. Choose a domain account for Unhiro. An ordinary account is usually enough.
2. In Unhiro, open [Credentials](/settings/credentials) and add a *Username and password* credential. Write the username as `DOMAIN\user` or `user@domain`.
3. Open [Platforms](/settings/platforms) and add Windows Active Directory with the address of one domain controller, such as `ldaps://dc01.example.com:636`.
4. Run the collection. Add one platform for each domain.

## Good to know

- The certificate of the domain controller must be valid for the name you enter. If your own authority issued it, whoever runs the Unhiro server must add that authority to the API and the worker (`SSL_CERT_FILE`).
- Turn off certificate verification only for a proxy or tunnel you trust.
- Sessions and members of local groups are not stored in the directory, so they are not collected.
- An unknown name under additional fields stops the run. Attributes that hold passwords are refused.
- Accounts synced to Microsoft Entra ID are joined to the same identity automatically.
