"""
Centralized table name constants for PostgreSQL models.

All table names are defined here to ensure consistency across the codebase
and make it easy to rename tables without searching through multiple files.
"""

# Audit and logging
TABLE_AUDIT_LOGS = "audit_logs"

# Query management
TABLE_SAVED_QUERIES = "saved_queries"

# Platform management
TABLE_PLATFORMS = "platforms"

# Task management
TABLE_TASKS = "tasks"
TABLE_TASK_EXECUTIONS = "task_executions"
TABLE_TASK_EXECUTION_LOGS = "task_execution_logs"

# Worker management
TABLE_WORKERS = "workers"
TABLE_WORKER_SETTINGS = "worker_settings"

# Credentials
TABLE_CREDENTIALS = "credentials"

# Risk engine
TABLE_RULE_DEFINITIONS = "rule_definitions"
TABLE_RISK_EVALUATION_RUNS = "risk_evaluation_runs"
TABLE_RISK_SNAPSHOT = "risk_snapshot"
TABLE_RISK_SNAPSHOT_OBJECTS = "risk_snapshot_objects"
TABLE_PERMISSION_RISK_STATEMENTS = "permission_risk_statements"
TABLE_BLAST_RADIUS_RULES = "blast_radius_rules"

# Tagging
TABLE_TAG_RULES = "tag_rules"
TABLE_ENTITY_TAGS = "entity_tags"
