"""Validated column filters and ordering for server-paged inventory grids."""

import json
import math
from typing import Optional
from fastapi import HTTPException, Query


class InventoryGridParams:
    def __init__(
        self,
        filter_model: Optional[str] = Query(None, max_length=10000),
        sort: Optional[str] = Query(None),
        sort_order: str = Query("asc", pattern="^(asc|desc)$"),
    ):
        self.sort = sort
        self.sort_order = sort_order
        try:
            self.model = json.loads(filter_model) if filter_model else {}
            if not isinstance(self.model, dict):
                raise ValueError()
        except (ValueError, TypeError):
            raise HTTPException(422, "Invalid inventory filter model")

    def apply(self, fields, clauses, params, default_order):
        # All expressions come from endpoint-owned allowlists, never user input.
        try:
            for i, (field, model) in enumerate(self.model.items()):
                expression, kind = fields[field]
                if not isinstance(model, dict) or model.get("filterType") != ("number" if kind == "number" else "text"):
                    raise ValueError()
                operation = model.get("type")
                key = f"grid_{i}"
                if kind == "tags":
                    # A list of tags: any one of them matches.
                    if operation in ("blank", "notBlank"):
                        clauses.append(f"size(coalesce({expression}, [])) {'=' if operation == 'blank' else '>'} 0")
                        continue
                    value = model.get("filter")
                    operators = {"contains": "CONTAINS", "equals": "=", "startsWith": "STARTS WITH", "endsWith": "ENDS WITH"}
                    if not isinstance(value, str):
                        raise ValueError()
                    clauses.append(f"any(t IN coalesce({expression}, []) WHERE t {operators[operation]} ${key})")
                    params[key] = value.strip().lower()
                    continue
                if operation in ("blank", "notBlank"):
                    blank = f"({expression} IS NULL OR toString({expression}) = '')"
                    clauses.append(blank if operation == "blank" else f"NOT {blank}")
                    continue
                value = model.get("filter")
                if kind == "number":
                    if isinstance(value, bool) or not isinstance(value, (float, int)) or not math.isfinite(value):
                        raise ValueError()
                    operators = {
                        "equals": "=",
                        "notEqual": "<>",
                        "lessThan": "<",
                        "lessThanOrEqual": "<=",
                        "greaterThan": ">",
                        "greaterThanOrEqual": ">=",
                    }
                    clauses.append(f"{expression} {operators[operation]} ${key}")
                    params[key] = value
                else:
                    if not isinstance(value, str):
                        raise ValueError()
                    operators = {
                        "contains": "CONTAINS",
                        "equals": "=",
                        "startsWith": "STARTS WITH",
                        "endsWith": "ENDS WITH",
                    }
                    if kind == "boolean":
                        if operation != "equals" or value.lower() not in ("true", "false"):
                            raise ValueError()
                        clauses.append(f"{expression} = ${key}")
                        params[key] = value.lower() == "true"
                    else:
                        clauses.append(f"toLower(coalesce(toString({expression}), '')) {operators[operation]} ${key}")
                        params[key] = value.lower()
            if self.sort:
                expression = fields[self.sort][0]
                return f"ORDER BY {expression} {self.sort_order.upper()}, {default_order.removeprefix('ORDER BY ')}"
            return default_order
        except (KeyError, TypeError, ValueError, AttributeError):
            raise HTTPException(422, "Unsupported inventory column, filter, or value")
