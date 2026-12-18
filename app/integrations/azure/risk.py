"""ARM scope selection for the shared risk workflow."""


def mark_previous_targets(graph):
    # Old targets must be rescored even when their last authorization disappears.
    graph.execute_write("""MATCH (e)-[:HAS_FINDING]->(f:RiskFinding)
        WHERE f.origins IS NOT NULL SET e:AzureRiskTarget""")


def mark_personas(graph):
    graph.execute_write("""MATCH (:AzureRiskTarget)<-[:HAS_IDENTITY|HAS_REGISTRATION]-(p:Persona)
        SET p:AzureRiskTarget""")


def clear_targets(graph):
    graph.execute_write("MATCH (n:AzureRiskTarget) REMOVE n:AzureRiskTarget")
