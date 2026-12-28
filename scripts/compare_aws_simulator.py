"""Compare the access engine with AWS's own policy simulator, on a collected account.

    python scripts/compare_aws_simulator.py PLATFORM_ID [--sample 60] [--seconds 60]

Read only. Asks AWS what a sample of identities may do with the account's resources and
prints where the two disagree. Identities known to have access are asked about first. The
simulator does not know resource policies for roles, so only the identities' own policies
and boundaries are compared; organization policies are left out unless Unhiro read them.
"""

import argparse
import random
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor

from app.integrations.aws.access import Loader
from app.integrations.aws.policy import MAYBE, UNKNOWN, YES, Resource, decide
from app.integrations.aws.services.client import Account, ClientError, code_of

ACTIONS = {"secret": ("secretsmanager:GetSecretValue", "secretsmanager:PutSecretValue"), "kms-key": ("kms:Decrypt",)}


def compare(conn, platform_id: int, account: Account, account_id: str, sample: int = 60, seconds: float = 60, seed: int = 1):
    """→ (counts, disagreements)"""
    loader = Loader(conn, platform_id)
    found = loader.identities(account_id)
    people = [i for a, i in found.identities.items() if found.nodes[a].get("role_kind") != "service_linked"]
    random.Random(seed).shuffle(people)
    resources = loader.resources(account_id)
    groups = {kind: [r for r in resources.values() if r["object_type"] == kind and r.get("manager") != "AWS"] for kind in ACTIONS}

    def ours(identity, action, node):
        return decide(identity, action, Resource(node["arn"], account_id, node.get("region"), tags=None)).answer

    def interesting(identity):
        return any(ours(identity, actions[0], node) is YES for kind, actions in ACTIONS.items() for node in groups[kind][:20])

    people.sort(key=lambda i: not interesting(i))
    half = sample // 2
    chosen = [*people[:half], *people[half:][-half:]]
    iam, stop, counts, wrong = account.client("iam"), time.monotonic() + seconds, Counter(), []

    def ask(identity):
        for kind, actions in ACTIONS.items():
            nodes = groups[kind]
            for start in range(0, len(nodes), 25):
                if time.monotonic() > stop:
                    counts["not asked: out of time"] += 1
                    return
                part = {n["arn"]: n for n in nodes[start:start + 25]}
                try:
                    results = iam.simulate_principal_policy(
                        PolicySourceArn=identity.arn, ActionNames=list(actions), ResourceArns=list(part), MaxItems=1000,
                    )["EvaluationResults"]
                except ClientError as error:
                    counts[f"not asked: {code_of(error)}"] += 1
                    continue
                for result in results:
                    action = result["EvalActionName"]
                    each = result.get("ResourceSpecificResults") or [
                        {"EvalResourceName": result["EvalResourceName"], "EvalResourceDecision": result["EvalDecision"]}]
                    for one in each:
                        node = part.get(one["EvalResourceName"])
                        if node is None:
                            continue
                        mine, theirs = ours(identity, action, node), one["EvalResourceDecision"] == "allowed"
                        if mine in (MAYBE, UNKNOWN):
                            counts["open: depends on the request"] += 1
                        elif (mine is YES) == theirs:
                            counts["agree: allowed" if theirs else "agree: denied"] += 1
                        else:
                            counts["DISAGREE"] += 1
                            wrong.append((identity.arn, action, node["arn"], mine.value, one["EvalResourceDecision"]))

    with ThreadPoolExecutor(4) as pool:
        list(pool.map(ask, chosen))
    counts["identities"] = len(chosen)
    return counts, wrong


def main():
    from app.db.neo4j import get_neo4j
    from app.db.postgres import SessionLocal
    from app.integrations.aws.services.client import Connection
    from app.integrations.aws.tasks.full_poll import AWSPollTask
    from app.services.microsoft import assigned

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("platform_id", type=int)
    parser.add_argument("--sample", type=int, default=60)
    parser.add_argument("--seconds", type=float, default=60)
    args = parser.parse_args()
    with SessionLocal() as db:
        connection = Connection(assigned(db, args.platform_id, AWSPollTask.name))
    counts, wrong = compare(get_neo4j(), args.platform_id, connection.base, connection.identity()["account_id"],
                            args.sample, args.seconds)
    for name, count in sorted(counts.items()):
        print(f"{count:7,} {name}")
    for row in wrong[:50]:
        print("  ", *row)


if __name__ == "__main__":
    main()
