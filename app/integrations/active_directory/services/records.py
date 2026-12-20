"""Directory entries → graph properties."""

import base64
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .client import Entry

COMMON = ("objectSid", "name", "displayName", "description", "whenCreated", "whenChanged", "adminCount")
ACCOUNT = (
    "sAMAccountName", "userPrincipalName", "userAccountControl", "primaryGroupID", "pwdLastSet", "lastLogonTimestamp",
    "accountExpires", "servicePrincipalName", "sIDHistory", "msDS-AllowedToDelegateTo",
    "msDS-AllowedToActOnBehalfOfOtherIdentity", "msDS-SupportedEncryptionTypes",
)

# object type → (filter, attributes). The account filters use sAMAccountType, which is indexed.
TYPES: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "ou": ("(objectCategory=organizationalUnit)", ("gPLink", "gPOptions")),
    "container": ("(objectCategory=container)", ()),
    "builtin": ("(objectCategory=builtinDomain)", ()),
    "gpo": ("(objectCategory=groupPolicyContainer)", ("gPCFileSysPath", "flags")),
    "external": ("(objectCategory=foreignSecurityPrincipal)", ()),
    "service_account": (
        "(|(objectCategory=msDS-GroupManagedServiceAccount)(objectCategory=msDS-ManagedServiceAccount))",
        (*ACCOUNT, "msDS-GroupMSAMembership", "dNSHostName"),
    ),
    "computer": (
        # Managed service accounts have the same account type.
        "(&(sAMAccountType=805306369)(objectCategory=computer))",
        (*ACCOUNT, "dNSHostName", "operatingSystem", "operatingSystemVersion", "ms-Mcs-AdmPwdExpirationTime",
         "msLAPS-PasswordExpirationTime"),
    ),
    "group": ("(objectCategory=group)", ("sAMAccountName", "mail", "groupType", "sIDHistory", "member")),
    "user": (
        "(sAMAccountType=805306368)",
        (*ACCOUNT, "mail", "employeeID", "title", "department", "company", "scriptPath", "homeDirectory"),
    ),
}
CERTIFICATE_TYPES: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "certificate_template": (
        "(objectClass=pKICertificateTemplate)",
        ("cn", "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag", "msPKI-RA-Signature", "pKIExtendedKeyUsage",
         "msPKI-Certificate-Application-Policy", "msPKI-Template-Schema-Version"),
    ),
    "certificate_authority": (
        "(objectClass=pKIEnrollmentService)", ("cn", "dNSHostName", "certificateTemplates"),
    ),
    "certificate_store": ("(objectClass=certificationAuthority)", ("cn",)),
}
DOMAIN = ("ms-DS-MachineAccountQuota", "minPwdLength", "lockoutThreshold", "gPLink")

# Schema class → our object type, for entries inherited by one class only.
CLASSES = {
    "user": "user", "computer": "computer", "group": "group", "organizationalUnit": "ou", "container": "container",
    "groupPolicyContainer": "gpo", "domainDNS": "domain", "builtinDomain": "builtin",
    "msDS-GroupManagedServiceAccount": "service_account", "msDS-ManagedServiceAccount": "service_account",
    "pKICertificateTemplate": "certificate_template", "pKIEnrollmentService": "certificate_authority",
}
LAPS = ("ms-Mcs-AdmPwd", "msLAPS-Password", "msLAPS-EncryptedPassword")

# Attributes holding passwords or keys; never read, even when asked for.
SECRET = {
    name.lower() for name in (
        *LAPS, "msLAPS-EncryptedPasswordHistory", "msLAPS-EncryptedDSRMPassword", "msLAPS-EncryptedDSRMPasswordHistory",
        "unicodePwd", "userPassword", "unixUserPassword", "msSFU30Password", "dBCSPwd", "ntPwdHistory", "lmPwdHistory",
        "supplementalCredentials", "msDS-ManagedPassword", "msFVE-RecoveryPassword", "msFVE-KeyPackage",
        "msTPM-OwnerInformation", "currentValue", "priorValue", "initialAuthIncoming", "initialAuthOutgoing",
        "trustAuthIncoming", "trustAuthOutgoing", "orclCommonAttribute", "msPKIAccountCredentials",
        "msPKIDPAPIMasterKeys", "msPKIRoamingTimeStamp",
    )
}
ATTRIBUTE = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,127}")

NEVER = (0, 0x7FFFFFFFFFFFFFFF)
EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)
WELL_KNOWN = {
    "S-1-0-0": "Nobody", "S-1-1-0": "Everyone", "S-1-5-2": "Network", "S-1-5-4": "Interactive", "S-1-5-6": "Service",
    "S-1-5-7": "Anonymous", "S-1-5-9": "Enterprise Domain Controllers", "S-1-5-11": "Authenticated Users",
    "S-1-5-15": "This Organization", "S-1-5-17": "IUSR", "S-1-5-19": "Local Service", "S-1-5-20": "Network Service",
}


def guid(raw: bytes) -> str:
    return str(uuid.UUID(bytes_le=raw))


def filetime(value: int) -> Optional[datetime]:
    if value in NEVER:
        return None
    try:
        return EPOCH + timedelta(microseconds=value // 10)
    except OverflowError:
        return None


def generalized(value: Optional[str]) -> Optional[datetime]:
    return datetime.strptime(value[:14], "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc) if value else None


def parent(dn: str) -> str:
    """The DN one level up. A comma inside a name is escaped."""
    return re.split(r"(?<!\\),", dn, maxsplit=1)[-1]


def extra_key(name: str) -> str:
    return "extra_" + name.replace("-", "_")


def _plain(value: bytes) -> str:
    try:
        text = value.decode("utf-8")
        if text.isprintable() or "\n" in text:
            return text
    except UnicodeDecodeError:
        pass
    return base64.b64encode(value).decode()


def extras(entry: Entry, names: Iterable[str]) -> Dict[str, Any]:
    """Configured attributes as stored: text, a list when it has several values."""
    result = {}
    for name in names:
        values = [_plain(v) for v in entry.all(name)]
        result[extra_key(name)] = (values if len(values) > 1 else values[0]) if values else None
    return result


def _account(entry: Entry) -> Dict[str, Any]:
    flags = entry.number("userAccountControl")
    spns = entry.texts("servicePrincipalName")
    return {
        "sam_account_name": entry.text("sAMAccountName"),
        "user_principal_name": (entry.text("userPrincipalName") or "").lower() or None,
        "account_enabled": not flags & 0x2,
        "password_not_required": bool(flags & 0x20),
        "password_never_expires": bool(flags & 0x10000),
        "smartcard_required": bool(flags & 0x40000),
        "unconstrained_delegation": bool(flags & 0x80000),
        "cannot_be_delegated": bool(flags & 0x100000),
        "des_only": bool(flags & 0x200000),
        "preauth_not_required": bool(flags & 0x400000),
        "protocol_transition": bool(flags & 0x1000000),
        "service_principal_names": spns or None,
        "has_spn": bool(spns),
        "delegates_to": entry.texts("msDS-AllowedToDelegateTo") or None,
        "encryption_types": entry.number("msDS-SupportedEncryptionTypes") or None,
        "password_last_set": filetime(entry.number("pwdLastSet")),
        # Replicated only every 9 to 14 days.
        "last_logon": filetime(entry.number("lastLogonTimestamp")),
        "account_expires": filetime(entry.number("accountExpires")),
    }


def properties(kind: str, entry: Entry) -> Dict[str, Any]:
    """A missing value is None, so one cleared in the directory is cleared here."""
    sid = entry.sid()
    result = {
        "object_id": guid(entry.raw("objectGUID")),
        "sid": sid,
        "object_type": kind,
        "name": entry.text("name"),
        "display_name": entry.text("displayName") or entry.text("name"),
        "distinguished_name": entry.dn,
        "description": entry.text("description"),
        "created_datetime": generalized(entry.text("whenCreated")),
        "changed_datetime": generalized(entry.text("whenChanged")),
        "admin_count": entry.number("adminCount") == 1,
    }
    if kind in ("user", "computer", "service_account"):
        result.update(_account(entry))
    if kind == "user":
        result.update(
            mail=(entry.text("mail") or "").lower() or None,
            # One person's accounts share it, but so do hundreds of service accounts: never merge on it.
            employee_id=entry.text("employeeID"), job_title=entry.text("title"),
            department=entry.text("department"), company=entry.text("company"),
            logon_script=entry.text("scriptPath"), home_directory=entry.text("homeDirectory"),
        )
    elif kind in ("computer", "service_account"):
        result["display_name"] = entry.text("name")
        result["dns_host_name"] = (entry.text("dNSHostName") or "").lower() or None
        if kind == "computer":
            result.update(
                operating_system=entry.text("operatingSystem"),
                operating_system_version=entry.text("operatingSystemVersion"),
                # 0x2000 is a writable domain controller, 0x4000000 a read-only one.
                is_domain_controller=bool(entry.number("userAccountControl") & 0x4002000),
                has_laps=bool(entry.raw("ms-Mcs-AdmPwdExpirationTime") or entry.raw("msLAPS-PasswordExpirationTime")),
            )
    elif kind == "group":
        flags = entry.number("groupType")
        result.update(
            display_name=entry.text("sAMAccountName") or result["display_name"],
            sam_account_name=entry.text("sAMAccountName"), mail=(entry.text("mail") or "").lower() or None,
            security_enabled=bool(flags & 0x80000000),
            group_scope=next((n for bit, n in ((2, "global"), (4, "domain local"), (8, "universal")) if flags & bit), None),
        )
    elif kind == "gpo":
        result.update(file_path=entry.text("gPCFileSysPath"), policy_flags=entry.number("flags"))
    elif kind == "ou":
        result["blocks_policy_inheritance"] = entry.number("gPOptions") == 1
    elif kind == "external":
        result["display_name"] = WELL_KNOWN.get(sid, entry.text("name"))
    elif kind == "domain":
        result.update(
            machine_account_quota=entry.number("ms-DS-MachineAccountQuota"),
            minimum_password_length=entry.number("minPwdLength"), lockout_threshold=entry.number("lockoutThreshold"),
        )
    elif kind == "certificate_template":
        enrollment = entry.number("msPKI-Enrollment-Flag")
        result.update(
            enrollee_supplies_subject=bool(entry.number("msPKI-Certificate-Name-Flag") & 0x1),
            enrollee_supplies_alternative_name=bool(entry.number("msPKI-Certificate-Name-Flag") & 0x10000),
            requires_manager_approval=bool(enrollment & 0x2),
            no_security_extension=bool(enrollment & 0x80000),
            authorized_signatures_required=entry.number("msPKI-RA-Signature"),
            extended_key_usages=entry.texts("pKIExtendedKeyUsage") or None,
            application_policies=entry.texts("msPKI-Certificate-Application-Policy") or None,
            schema_version=entry.number("msPKI-Template-Schema-Version"),
        )
    elif kind == "certificate_authority":
        result["dns_host_name"] = (entry.text("dNSHostName") or "").lower() or None
    return result


def policy_links(value: Optional[str]) -> List[Tuple[str, bool]]:
    """gPLink → (policy DN, enforced). Disabled links are left out."""
    found = re.findall(r"\[LDAP://([^;\]]+);(\d+)\]", value or "", re.IGNORECASE)
    return [(dn.lower(), bool(int(options) & 2)) for dn, options in found if not int(options) & 1]


def delegation_hosts(spns: Iterable[str]) -> Dict[str, List[str]]:
    """Host name → the delegated services on it."""
    hosts: Dict[str, List[str]] = {}
    for spn in spns:
        parts = spn.split("/")
        if len(parts) > 1:
            hosts.setdefault(parts[1].split(":")[0].lower(), []).append(spn)
    return hosts


def skipped_container(dn: str) -> bool:
    """Below CN=System only the template for protected accounts says anything about access."""
    lower = dn.lower()
    return ",cn=system,dc=" in lower and not lower.startswith(("cn=adminsdholder,cn=system,", "cn=policies,cn=system,"))
