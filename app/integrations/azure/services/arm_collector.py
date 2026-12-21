import time
from urllib.parse import urlsplit

import httpx

HOST = "https://management.azure.com"
DATASETS = {
    "resource-groups": ("resourcegroups", "2021-04-01"),
    "resources": ("resources", "2021-04-01"),
    "role-definitions": (
        "providers/Microsoft.Authorization/roleDefinitions",
        "2022-04-01",
    ),
    "role-assignments": (
        "providers/Microsoft.Authorization/roleAssignments",
        "2022-04-01",
    ),
    # Roles that can be activated through PIM but are not active.
    "role-eligibilities": (
        "providers/Microsoft.Authorization/roleEligibilityScheduleInstances",
        "2020-10-01",
    ),
    "denies": ("providers/Microsoft.Authorization/denyAssignments", "2022-04-01"),
    "key-vaults": ("providers/Microsoft.KeyVault/vaults", "2023-07-01"),
}


# The few settings that decide which grants work, for the types whose access is reported.
SETTINGS = """case(
 type =~ 'microsoft.containerservice/managedclusters', bag_pack(
  'disableLocalAccounts', properties.disableLocalAccounts, 'aadProfile', properties.aadProfile,
  'privateCluster', properties.apiServerAccessProfile.enablePrivateCluster),
 type =~ 'microsoft.storage/storageaccounts', bag_pack(
  'allowSharedKeyAccess', properties.allowSharedKeyAccess, 'allowBlobPublicAccess', properties.allowBlobPublicAccess,
  'publicNetworkAccess', properties.publicNetworkAccess, 'defaultAction', properties.networkAcls.defaultAction),
 dynamic(null))"""


class Expired(Exception):
    pass


class Incomplete(Exception):
    pass


class Arm:
    def __init__(self, credential, check=lambda: None):
        self.deadline = time.monotonic() + 3600
        self.credential = credential
        self.check = check
        self.http = httpx.Client(timeout=45, follow_redirects=False)

    def request(self, url, body=None):
        if urlsplit(url).netloc != "management.azure.com" or not url.startswith(
            HOST + "/"
        ):
            raise Incomplete()
        for attempt in range(5):
            self.check()
            if isinstance(self.credential, str) and time.monotonic() >= self.deadline:
                raise Expired()
            token = (
                self.credential
                if isinstance(self.credential, str)
                else self.credential.get_token(HOST + "/.default").token
            )
            response = self.http.request(
                "POST" if body is not None else "GET",
                url,
                json=body,
                headers={"Authorization": "Bearer " + token},
            )
            if response.status_code == 401:
                raise Expired("Submit a replacement Microsoft token")
            if response.status_code not in (429, 500, 502, 503, 504):
                break
            time.sleep(min(60, int(response.headers.get("retry-after", 2**attempt))))
        response.raise_for_status()
        return response.json()

    def pages(self, path, probe=False, body=None):
        url = HOST + path
        seen = set()
        while url:
            if url in seen:
                raise Incomplete()
            seen.add(url)
            data = self.request(url, body)
            if not isinstance(data.get("value"), list):
                raise Incomplete()
            yield from data["value"]
            if probe:
                return
            url = data.get("nextLink")

    def hierarchy(self, selected, probe):
        groups = []
        for item in self.pages(
            "/providers/Microsoft.Management/getEntities?api-version=2020-05-01",
            probe,
            {},
        ):
            arm = item["id"].lower()
            if arm.startswith("/subscriptions/"):
                if arm.split("/")[-1] in selected:
                    groups.append(item)
            elif "/managementgroups/" in arm:
                groups.append(item)
        return groups

    def resources(self, sub):
        options = {"resultFormat": "objectArray", "$top": 1000}
        seen = set()
        while True:
            result = self.request(
                HOST
                + "/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01",
                {
                    "subscriptions": [sub],
                    "query": "Resources | order by id asc | project id,name,type,location,tags,sku,identity,clientId=properties.clientId,principalId=properties.principalId,resourceGroup,subscriptionId,settings="
                    + SETTINGS,
                    "options": options,
                },
            )
            yield from result["data"]
            token = result.get("$skipToken")
            if not token:
                if str(result.get("resultTruncated")).lower() == "true":
                    raise Incomplete()
                return
            if token in seen:
                raise Incomplete()
            seen.add(token)
            options["$skipToken"] = token

    def collect(self, sub, dataset, probe=False):
        if dataset == "resources" and not probe:
            try:
                return list(self.resources(sub))
            except (httpx.HTTPError, Incomplete, KeyError):
                pass
        path, version = DATASETS[dataset]
        return list(
            self.pages(f"/subscriptions/{sub}/{path}?api-version={version}", probe)
        )
