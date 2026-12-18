"""Permission risk statements: per-grant, editable permission risk logic.

A statement = matcher (which permissions) + condition (over per-grant facts) →
level/score/reason. Every matching statement fires on a grant edge; the highest
level wins and is written on the edge (`effective_risk_level`). Parents (apps,
SPs, rules) read edges, never the permission node.

Generic and platform-agnostic: integrations register a fact catalog
(`facts.register_catalog`) and a resolver that builds facts per native edge.
"""
