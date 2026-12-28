"""Try a connection before the first read: who it is, which accounts open, what is missing.

Only asks AWS what the identity may do. Nothing is read or stored, and error texts from
AWS are never passed on, only the names of errors and permissions.
"""

from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List

from .services.client import DENIED, Account, BotoCoreError, ClientError, Connection, code_of
from .services.organization import choose, read_organization
from .setup import contents, permissions

SAMPLE = 5


def principal_of(arn: str) -> str:
    """The role behind a role session; anything else is itself."""
    parts = arn.split(":", 5)
    if parts[2] == "sts" and parts[5].startswith("assumed-role/"):
        return f"arn:{parts[1]}:iam::{parts[4]}:role/{parts[5].split('/')[1]}"
    return arn


def _allowed(account: Account, arn: str, actions: List[str]) -> Dict[str, bool]:
    iam, found = account.client("iam"), {}
    for start in range(0, len(actions), 50):
        reply = iam.simulate_principal_policy(PolicySourceArn=arn, ActionNames=actions[start:start + 50], MaxItems=1000)
        found |= {r["EvalActionName"]: r["EvalDecision"] == "allowed" for r in reply["EvaluationResults"]}
    return found


def _account(connection: Connection, config, account: Dict[str, Any], me: Dict[str, str]) -> Dict[str, Any]:
    result = {"account_id": account["id"], "name": account.get("name"), "ok": False, "missing": [], "problem": None,
              "reads_contents": [], "checked": False}
    opened, own = None, connection.base
    try:
        if config.role_name:
            arn = f"arn:{me['partition']}:iam::{account['id']}:role/{config.role_name}"
            try:
                opened = own = connection.assume(arn, config.external_id or None)
            except ClientError as error:
                if account["id"] != me["account_id"]:
                    result["problem"] = (
                        f"The role {config.role_name} can't be used. Check that it exists, trusts {me['arn']} and has the "
                        "external ID shown here." if code_of(error) in DENIED else f"AWS answered {code_of(error)}")
                    return result
        elif account["id"] != me["account_id"]:
            result["problem"] = "Enter the role to use in other accounts"
            return result
        who = principal_of(own.client("sts").get_caller_identity()["Arn"])
        result["ok"] = True
        if who.endswith(":root"):
            result.update(checked=True, reads_contents=contents(), problem="This is the root user's key. Use a read-only user.")
            return result
        try:
            allowed = _allowed(own, who, permissions(config.resource_types) + contents())
        except ClientError as error:
            if code_of(error) not in DENIED:
                raise
            result["missing"] = ["iam:SimulatePrincipalPolicy"]
            return result
        result.update(checked=True, missing=[a for a in permissions(config.resource_types) if not allowed.get(a)],
                      reads_contents=[a for a in contents() if allowed.get(a)])
    except (ClientError, BotoCoreError) as error:
        result["problem"] = f"AWS answered {code_of(error)}"
    finally:
        if opened:
            opened.close()
    return result


def probe(connection: Connection, config) -> Dict[str, Any]:
    me = connection.identity()
    if config.account_id and config.account_id != me["account_id"]:
        raise ValueError("The access key belongs to another AWS account than before. Add a new platform for it.")
    found = read_organization(connection.base, me["partition"])
    result = {"identity": me["arn"], "account_id": me["account_id"], "in_organization": bool(found.id),
              "limits_known": not found.id or found.policies_readable, "accounts": 0, "problem": None, "sample": []}
    if config.accounts == "organization":
        if not found.complete:
            result["problem"] = (f"The accounts can't be listed: {found.missing} is not allowed. Use a key of the management "
                                 "account or of a delegated administrator account.") if found.missing else \
                "This account is not part of an organization."
            return result
        chosen = list(choose(found, config.include, config.exclude).values())
        if not chosen:
            result["problem"] = "No active account matches the chosen organizational units."
    else:
        ids = config.account_ids if config.accounts == "list" else [me["account_id"]]
        chosen = [found.accounts.get(i) or {"id": i, "name": None} for i in ids]
    result["accounts"] = len(chosen)
    with ThreadPoolExecutor(SAMPLE) as pool:
        # Spread over the list, so accounts of different ages and OUs are tried.
        sample = chosen[::max(1, -(-len(chosen) // SAMPLE))][:SAMPLE]
        result["sample"] = list(pool.map(lambda a: _account(connection, config, a, me), sample))
    return result
