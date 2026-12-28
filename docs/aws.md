# Amazon Web Services

One platform reads one account, a list of accounts, or a whole organization, with read-only access. It collects IAM,
secrets and KMS keys, and works out **who can use what, and which policy statement decides it**.
Contents, such as the value of a secret, are never read.

## Setup

1. **Settings → Platforms → Add → Amazon Web Services.** Under *Collection*, choose which accounts to read.
2. Under *Connect*, run the commands shown. For one account they create a read-only user. For an organization
   they create a user that may only use a read-only role, and a StackSet that creates this role in every account. A
   StackSet needs trusted access for CloudFormation in AWS Organizations, and leaves out the management account.
3. Enter the access key and **Test connection**. It names missing permissions, and warns when the key could read
   contents. In an organization it tries up to five accounts; the first read tries all of them.

New accounts are included on the next read. The first read pins the account and organization, so a key of another one
is refused. Permissions in detail: `required-permissions.md`.

Nothing is taken from the environment: a worker's own `AWS_*` variables, profiles and instance role are never used.

## Reading

A unit of work is account × region × dataset. Its state is in `aws_coverage` and under *Coverage*, grouped by cause.

- Eight accounts are read side by side, with their own limit on calls. Throttled calls are repeated by the AWS client.
- One account, region or type that fails doesn't stop the rest.
- A read that was cut off continues within 12 hours with the units that are missing.
- Objects are deleted only within a unit that was read completely. An account that left stays, marked
  `present = false`.

## Graph

Nodes and relationships: `identity-graph-model.md`, section 8.

## Access

`policy/` decides about one identity, action and resource, without a database or AWS calls.

| Result | Meaning |
|---|---|
| Allowed | Everything Unhiro can read allows it |
| Potential | It depends on the request, such as source address or MFA; the condition is named |
| Unknown | A policy could not be read, or uses something Unhiro can't evaluate |
| Denied | Not allowed, or explicitly denied. Not listed |

It covers identity policies, groups, permission boundaries, resource policies, KMS key policies and grants, SCPs and
RCPs at every level, access between accounts, and roles that are used one after another (three steps). It does not
know session policies or VPC endpoint policies. If the organization's policies can't be read, the page says so; they
can only take access away.

`access.py` asks these questions of the graph. It works account by account and looks at another account only where a
policy names it. Pairs are never stored. Each account's summary keeps counts and flags on the nodes (`is_admin`,
`can_escalate`, `read_secret_count`, `outside_accounts`, …), which lists and risk rules use.

`can_escalate` covers common ways to become administrator (changing one's own policies, taking over an
administrator, handing an administrator role to a service). It is not a proof that no other way exists.

Compare the engine with AWS's own policy simulator on a collected account:

```bash
python scripts/compare_aws_simulator.py PLATFORM_ID --sample 80
```

## People

An IAM user joins a person when its name, or its `email` or `mail` tag, is an address already known from Entra or Active
Directory. Other users, and roles, are workloads. Service-linked and Identity Center roles have no identity of
their own.

## Add a resource type

1. Add `resources/<type>.py` with one `ResourceType`: how to read it, the permissions that needs, its columns, and its
   capabilities (the actions worth asking about). `secret.py` is a good example.
2. Add it to `TYPES` in `resources/__init__.py`.

That is all. Collection, coverage, setup commands, access answers, counts, list and page follow from it. Rules
about it go in `rules.py`. List every call that returns contents in `contents`: setup denies it. If nothing is
allowed without the resource's own policy, as with KMS keys, set `closed`. A capability that depends on
another resource, such as a key, lists it in `needs`.

## Tests

`tests/aws/fake.py` is a made-up organization of any size. Tests that need Neo4j use a disposable one:

```bash
UNHIRO_TEST_NEO4J=bolt://localhost:7687 python -m pytest tests/test_aws_collect.py tests/test_aws_product.py
```
