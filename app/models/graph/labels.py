"""Generic, cross-platform graph label and relationship constants.

These live above the per-platform "waterline" (see
docs/identity-graph-model.md). Platform integrations stamp these mixin labels
on their native nodes so cross-cutting queries (risk, credential expiry, scope
traversal) can treat every platform uniformly without homogenizing the native
subgraphs.
"""

# ── Cross-cutting mixin labels (secondary labels on native nodes) ────────────
LABEL_IDENTITY = "Identity"        # a thing that authenticates and holds access
LABEL_RISK_OBJECT = "RiskObject"   # anything the risk engine scores
LABEL_CREDENTIAL = "Credential"    # secret material with a uniform expires_at
LABEL_SCOPE = "Scope"              # account / boundary node in the scope tree
LABEL_CLOUD_ACCOUNT = "CloudAccount"  # the top-level boundary (tenant/account/org)

# ── Generic spine + scope edges ──────────────────────────────────────────────
REL_CONTAINS = "CONTAINS"          # Scope -> contained node (the boundary tree)
REL_HAS_FINDING = "HAS_FINDING"    # RiskObject -> RiskFinding
