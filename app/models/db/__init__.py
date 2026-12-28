"""Database models - organized by domain."""

from app.models.db.audit import AuditLog
from app.models.db.blast_radius_rule import BlastRadiusRule
from app.models.db.credential import Credential
from app.models.db.permission_risk_statement import PermissionRiskStatement
from app.models.db.platform import Platform
from app.models.db.risk_evaluation_run import RiskEvaluationRun
from app.models.db.risk_snapshot import RiskSnapshot, RiskSnapshotObject
from app.models.db.rule_definition import RuleDefinition
from app.models.db.tag import EntityTag, TagRule
from app.models.db.task import Task
from app.models.db.task_execution import TaskExecution
from app.models.db.task_execution_log import TaskExecutionLog
from app.models.db.worker import Worker, WorkerSetting

__all__ = [
    "AuditLog",
    "BlastRadiusRule",
    "PermissionRiskStatement",
    "Platform",
    "RiskEvaluationRun",
    "RiskSnapshot",
    "RiskSnapshotObject",
    "RuleDefinition",
    "EntityTag",
    "TagRule",
    "Task",
    "TaskExecution",
    "TaskExecutionLog",
    "Credential",
    "Worker",
    "WorkerSetting",
]
from app.models.db.azure import Coverage
from app.models.db.aws import AWSCoverage
