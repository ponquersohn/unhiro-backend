"""Historical Power BI user scopes absent from current resource definitions.

Source: https://github.com/CriticalPathTraining/PowerBiEmbedded/blob/master/Scripts/PowerBiServicePermissions.txt
Use only as a fallback for delegated scopes on this resource.
"""

POWER_BI_APP_ID = "00000009-0000-0000-c000-000000000000"
LEGACY_SCOPES = {
    "47df08d3-85e6-4bd3-8c77-680fbe28162e": "Group.Read.All",
    "a65a6bd9-0978-46d6-a261-36b3e6fdd32e": "Group.Read",
    "ecc85717-98b0-4465-af6d-1cbba6f9c961": "Data.Alter_Any",
    "ecf4e395-4315-4efa-ba57-a253fe0438b4": "Metadata.View_Any",
}
