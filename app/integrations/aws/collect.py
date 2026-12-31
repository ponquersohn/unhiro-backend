"""Read an organization, one account at a time.

Accounts are independent: each is opened, read, written and summed up on its own, and only
then forgotten, so memory does not grow with their number. Within an account the unit is one
dataset in one region. A unit that failed keeps what was read before; a scan that was cut
off continues with the units it had not finished.
"""

import logging
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from botocore.exceptions import BotoCoreError, ClientError

from app.workers.task_log import log_event

from . import access
from .graph import Graph
from .resources import Item, Reader, ResourceType, selected
from .services import iam
from .services.client import DENIED, Account, code_of, permission_of
from .services.organization import choose, read_organization

logger = logging.getLogger(__name__)
ACCOUNTS, UNITS = 8, 6  # read side by side: accounts, and units of one account
RESUME_WITHIN = timedelta(hours=12)
GLOBAL = "global"
RUN = ("*", GLOBAL, "run")  # the coverage row of the scan itself
AVAILABLE, PARTIAL, DENIED_STATE, FAILED, RUNNING, LEFT = "Available", "Partial", "Denied", "Failed", "Running", "Left"


class Cancelled(Exception):
    pass


class CoverageStore:
    """Coverage rows in Postgres. Every write is its own short session: units run in threads."""

    def __init__(self, sessions, platform_id: int):
        self.sessions, self.platform = sessions, platform_id
        self.scan = ""

    def _model(self):
        from app.models.db import AWSCoverage
        return AWSCoverage

    def begin(self, resume: bool = True) -> bool:
        """Start a scan, or continue one that was cut off → whether it continues."""
        model = self._model()
        with self.sessions() as db:
            row = db.get(model, (self.platform, *RUN))
            now = datetime.now(timezone.utc)
            continued = bool(resume and row and row.state == RUNNING and row.last_success and now - row.last_success < RESUME_WITHIN)
            if not continued:
                self.scan = str(uuid.uuid4())
                db.merge(model(platform_id=self.platform, account_id=RUN[0], region=RUN[1], dataset=RUN[2],
                               scan=self.scan, state=RUNNING, updated_at=now, last_success=now))
                db.commit()
            else:
                self.scan = row.scan
        return continued

    def done(self) -> set:
        model = self._model()
        with self.sessions() as db:
            return {(r.account_id, r.region, r.dataset) for r in db.query(model).filter_by(
                platform_id=self.platform, scan=self.scan, state=AVAILABLE)}

    def save(self, account: str, region: str, dataset: str, state: str, **facts) -> None:
        model, now = self._model(), datetime.now(timezone.utc)
        with self.sessions() as db:
            row = db.get(model, (self.platform, account, region, dataset))
            if row is None:
                row = model(platform_id=self.platform, account_id=account, region=region, dataset=dataset)
                db.add(row)
            row.scan, row.state, row.updated_at = self.scan, state, now
            row.missing, row.issues = facts.get("missing"), facts.get("issues") or None
            if state in (AVAILABLE, PARTIAL):
                row.item_count, row.last_success = facts.get("count"), now
            db.commit()

    def finish(self, present: List[str], known: bool) -> None:
        model = self._model()
        with self.sessions() as db:
            db.get(model, (self.platform, *RUN)).state = AVAILABLE
            old = db.query(model).filter(model.platform_id == self.platform, model.scan != self.scan)
            if known:  # accounts that are gone; what is left are regions or datasets no longer chosen
                old.filter(~model.account_id.in_([*present, "*"])).update({"state": LEFT}, synchronize_session=False)
            old.filter(model.account_id.in_(present)).delete(synchronize_session=False)
            db.commit()


def failure(error: Exception, service: str) -> Tuple[str, str]:
    """→ (state, what is missing). Only operation and error names, never message text."""
    code = code_of(error)
    if code in DENIED:
        return DENIED_STATE, permission_of(error, service)
    return FAILED, f"{permission_of(error, service)}: {code}"


def resource_batch(kind: ResourceType, items: List[Item], account_id: str, partition: str) -> iam.Batch:
    batch, home = iam.Batch(), iam.account_arn(partition, account_id)
    for item in items:
        node = {
            **item.fields, "tags": None if item.tags is None else iam.json.dumps(item.tags),
            "resource_policy": iam.text(item.policy), "policy_unreadable": item.policy_unreadable,
            "grants": iam.json.dumps(item.grants) if item.grants else None,
        }
        batch.node(kind.key, item.arn, item.name, **node)
        for relation, target in item.links:
            batch.edge(relation, item.arn, target)
        for principal in access.mentioned({"arn": item.arn, **node}):
            if principal != home:
                batch.edge("ALLOWS_PRINCIPAL", item.arn, principal)
    return batch


class Collector:
    def __init__(self, conn, platform, config, connection, coverage: CoverageStore,
                 progress: Callable[[str, float, str], None], check: Callable[[], None] = lambda: None):
        self.conn, self.platform, self.config = conn, platform, config
        self.connection, self.coverage, self.progress, self.check = connection, coverage, progress, check
        self.types = selected(config.resource_types)
        self._state = threading.Lock()
        self._summing = threading.Lock()  # pure computation: side by side it would only be slower
        self.report: Dict[str, Any] = {"accounts": 0, "accounts_failed": 0, "units": 0, "units_with_gaps": 0, "objects": 0, "removed": 0}
        self._again: List[str] = []
        self._shared: Dict[str, Any] = {}

    def run(self) -> Dict[str, Any]:
        me = self.connection.identity()
        self.home, self.partition = me["account_id"], me["partition"]
        pinned = self.config.account_id
        if pinned and pinned != self.home:
            raise ValueError("The credential belongs to another AWS account than before. Add a new platform for it.")
        self.progress("discovery", 2, "Finding accounts")
        self.organization = read_organization(self.connection.base, self.partition)
        if self.config.organization_id and self.organization.id and self.config.organization_id != self.organization.id:
            raise ValueError("The account belongs to another organization than before. Add a new platform for it.")
        accounts = self._accounts()
        continued = self.coverage.begin()
        self.graph = Graph(self.conn, self.platform, self.coverage.scan)
        self.done = self.coverage.done() if continued else set()
        if continued:
            log_event(logger, f"Continuing an interrupted read: {len(self.done):,} parts are already done")
        self._write_organization(accounts)
        self._read_all(accounts)
        self.progress("finish", 97, "Finishing")
        known = self.config.accounts != "organization" or self.organization.complete
        self.report |= self.graph.finish(accounts, known)
        self.coverage.finish(list(accounts), known)
        self.report |= {"account_id": self.home, "organization_id": self.organization.id, "resumed": continued}
        return self.report

    def _accounts(self) -> Dict[str, Dict[str, Any]]:
        known = self.organization.accounts
        if self.config.accounts == "organization":
            if not self.organization.complete:
                missing = self.organization.missing
                raise ValueError(
                    f"The accounts of the organization can't be listed. Allow {missing}, from the management account or a "
                    "delegated administrator account." if missing else "This account is not part of an organization.")
            chosen = choose(self.organization, self.config.include, self.config.exclude)
            if not chosen:
                raise ValueError("No active account matches the chosen organizational units")
            return chosen
        ids = self.config.account_ids if self.config.accounts == "list" else [self.home]
        return {i: known.get(i) or {"id": i, "name": i, "status": None, "path": None} for i in ids}

    def _write_organization(self, accounts) -> None:
        found = self.organization
        limits_known = not found.id or found.policies_readable
        everyone = {**found.accounts, **accounts}
        self.graph.accounts([{
            "arn": iam.account_arn(self.partition, a["id"]), "name": a["name"], "account_id": a["id"], "status": a["status"],
            "path": a.get("path"), "organization_id": found.id if a["id"] in found.accounts or a["id"] == self.home else None,
            "management": a["id"] == found.management_account, "limits_known": limits_known, "collected": a["id"] in accounts,
        } for a in everyone.values()])
        self.graph.write(found.batch, "organization", None)
        if found.policies_readable or (found.complete and not found.missing):
            self.graph.sweep("organization", None)

    def _read_all(self, accounts) -> None:
        total, finished = len(accounts), 0
        pool = ThreadPoolExecutor(max_workers=min(ACCOUNTS, total), thread_name_prefix="aws-account")
        try:
            jobs = {pool.submit(self._account, account_id): account_id for account_id in accounts}
            for job in as_completed(jobs):
                job.result()
                self.check()
                finished += 1
                self.progress("accounts", 5 + 88 * finished / total, f"{finished:,} of {total:,} accounts read")
        except BaseException:
            pool.shutdown(wait=False, cancel_futures=True)
            raise
        pool.shutdown()
        if total > 1 and self._again:
            # Another account's identities may not have been read yet the first time.
            self.progress("cross-account", 94, "Resolving access between accounts")
            for account_id in self._again:
                self.check()
                access.summarize(self.conn, self.platform.id, account_id)

    def _open(self, account_id: str) -> Account:
        if self.config.role_name:
            arn = f"arn:{self.partition}:iam::{account_id}:role/{self.config.role_name}"
            try:
                return self.connection.assume(arn, self.config.external_id or None)
            except ClientError:
                if account_id != self.home:
                    raise
        elif account_id != self.home:
            raise ValueError("Set the role to use in other accounts")
        return self.connection.base

    def _account(self, account_id: str) -> None:
        try:
            self.check()
            account = self._open(account_id)
        except Cancelled:
            raise
        except (ClientError, BotoCoreError, ValueError) as error:
            state, missing = failure(error, "sts") if not isinstance(error, ValueError) else (FAILED, "role")
            self.coverage.save(account_id, GLOBAL, "account", state, missing=missing)
            self._count(accounts_failed=1)
            return
        try:
            regions = self._regions(account, account_id)
            self.coverage.save(account_id, GLOBAL, "account", AVAILABLE if regions else PARTIAL,
                               missing=None if regions else "ec2:DescribeRegions", count=len(regions))
            units = [(GLOBAL, name, None) for name in iam.DATASETS]
            units += [(region, t.key, t) for t in self.types for region in (regions if t.regional else [GLOBAL])]
            units = [u for u in units if (account_id, u[0], u[1]) not in self.done]
            # Identities first: everything else refers to them.
            for group in ([u for u in units if u[1] == "iam"], [u for u in units if u[1] != "iam"]):
                if group:
                    with ThreadPoolExecutor(max_workers=UNITS, thread_name_prefix="aws-unit") as pool:
                        list(pool.map(lambda u: self._unit(account, account_id, *u), group))
        finally:
            if account is not self.connection.base:
                account.close()
        with self._summing:
            crossing = access.summarize(self.conn, self.platform.id, account_id)
        if crossing:
            with self._state:
                self._again.append(account_id)
        self._count(accounts=1)

    def _regions(self, account: Account, account_id: str) -> List[str]:
        if self.config.regions:
            return self.config.regions
        try:
            return sorted(r["RegionName"] for r in account.client("ec2").describe_regions()["Regions"])
        except (ClientError, BotoCoreError):
            return []

    def _unit(self, account: Account, account_id: str, region: str, dataset: str, kind: Optional[ResourceType]) -> None:
        self.check()
        place = None if region == GLOBAL else region
        reader = Reader(account, account_id, self.partition, place, self._shared)
        try:
            if kind:
                batch = resource_batch(kind, kind.read(reader), account_id, self.partition)
            else:
                batch = iam.DATASETS[dataset][0](reader)
        except (ClientError, BotoCoreError) as error:
            service = kind.permissions[0].split(":")[0] if kind else "iam"
            state, missing = failure(error, service)
            self.coverage.save(account_id, region, dataset, state, missing=missing)
            self._count(units=1, units_with_gaps=1)
            return
        self.graph.write(batch, dataset, account_id, place)
        removed = self.graph.sweep(dataset, account_id, place)
        self.coverage.save(account_id, region, dataset, PARTIAL if reader.issues else AVAILABLE,
                           missing=", ".join(sorted(reader.issues)) or None, issues=reader.issues, count=batch.count)
        self._count(units=1, units_with_gaps=int(bool(reader.issues)), objects=batch.count, removed=removed)

    def _count(self, **changes) -> None:
        with self._state:
            for key, value in changes.items():
                self.report[key] += value
