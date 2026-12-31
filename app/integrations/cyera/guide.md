## Set up

1. In Cyera, create an API client for Unhiro.
2. In Unhiro, open [Credentials](/settings/credentials) and add its client ID and secret.
3. Open [Platforms](/settings/platforms), add Cyera and select the region of your Cyera account.
4. Run the import with **Report only** on. It shows how many users would get each level and saves nothing on them.
5. When the numbers look right, turn **Report only** off and run it again.

## Good to know

- Cyera adds facts to accounts that other platforms collected. It adds no accounts of its own, so collect Microsoft Entra ID first.
- Unhiro only reads from Cyera.
