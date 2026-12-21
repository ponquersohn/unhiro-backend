# Windows Active Directory

One platform reads one domain over LDAPS, with read-only access. It collects what an attack-path analysis needs
from LDAP. Sessions and local group members are not in the directory and are not collected.

## Setup

1. **Settings → Credentials**: add a *Username and password* credential. The username is `DOMAIN\user` or
   `user@domain`, and may belong to another domain of the forest.
2. **Settings → Platforms**: add *Windows Active Directory* with `ldaps://host:port` of **one** domain controller.
   The certificate must be valid for this host name. If an internal authority issued it, set `SSL_CERT_FILE`
   to a PEM bundle for the API and the worker. The bundle replaces the system's list, so include the public
   authorities too. Turn off verification only for a proxy or tunnel you trust.
3. **Additional fields**: LDAP names to read per user, group or computer. They are saved as `extra_<name>`.
   An unknown name stops the run; attributes that hold passwords are refused.

`employeeID` is always read, as `employee_id`.

## Graph

Every object is an `:ADObject` (key: objectGUID and platform) with a second label: `ADDomain`,
`ADOrganizationalUnit`, `ADContainer`, `ADGroupPolicy`, `ADUser`, `ADServiceAccount`, `ADComputer`, `ADGroup`,
`ADExternalPrincipal`, `ADCertificateTemplate`, `ADCertificateAuthority`, `ADCertificateStore`.

| Relationship | Meaning |
|---|---|
| `CONTAINS` | domain, OU or container → what is directly in it |
| `MEMBER_OF` | member → group; `primary` marks the primary group |
| `HAS_AD_RIGHT {rights}` | principal → object it can change, as set on that object |
| `HAS_INHERITABLE_AD_RIGHT {rights, applies_to, one_level}` | principal → container whose content it can change |
| `APPLIES_POLICY_TO {enforced}` | group policy → domain or OU |
| `ALLOWED_TO_DELEGATE`, `ALLOWED_TO_ACT` | account → computer it can impersonate users on |
| `CAN_READ_PASSWORD` | principal → managed service account |
| `HAS_SID_HISTORY` | account → former identity whose rights it still has |
| `TRUSTS` | trusting domain → domain whose accounts it lets in |
| `PUBLISHED_BY` | certificate template → authority that issues it |

Rights use the common names of Active Directory attack paths (`GenericAll`, `WriteDacl`, …). **Inherited entries are not copied to every object.** They are stored once, on the
container that defines them. An inheritable right reaches what the container `CONTAINS`, of class `applies_to`, down
to the first object with `acl_protected`. `rules.py` (`EFFECTIVE`) shows the query. Deny entries are not evaluated;
objects that have one carry `has_deny_entries`.

Principals of domains that are not collected appear as `ADExternalPrincipal`. When their domain is added as a
platform, the link run that follows its first read replaces them with the real accounts. If an account is later
deleted there, what other domains granted it is missing until they are read again.

## People

The link run (`app/services/people.py`) matches accounts after every read. An account joins the identity of the
Entra user synced from the same SID; otherwise the identity with its email, unless several accounts of the domain
share that email; otherwise the one with its UPN. `employee_id` finds all accounts of one
person (saved query *All Accounts of One Employee*) but never merges identities, because some IDs cover hundreds of accounts.

## Reading large domains

A domain controller may stall on a search that matches hundreds of thousands of objects. A search without an answer for
30 seconds is split into ranges of `uSNCreated`. Those numbers belong to one controller. If the
connection drops, the pull reconnects for up to two minutes, and if another controller of the same domain answers, the
current search begins again there. Objects already read are not read twice. Objects are
deleted from the graph only after everything was read.

A controller hands out at most 1,500 members of a group at a time; the pull asks for the rest until it has them all.

## Rules

`app/integrations/active_directory/rules.py`, prefix `ad_`. The rules are built-in and editable, like the others.
