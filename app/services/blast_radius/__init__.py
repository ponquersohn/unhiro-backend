"""Data Blast Radius: how much sensitive data is exposed if an account is misused.

Three layers, so several products can contribute to one level:

1. A source (Cyera, ...) writes facts on the account, in its own properties
   (`sources.py`, `store.py`).
2. Editable rules turn facts into a level; the highest matching level wins
   (`rules.py`).
3. `calculate.py` writes one result on the account and the highest account
   level on its persona.

Deliberately separate from the risk engine: no RiskFinding nodes, so an
account's or persona's overall risk never changes because of it.
"""
