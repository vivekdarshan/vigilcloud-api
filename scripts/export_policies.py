"""Write the policy catalogue that the database is seeded with.

    python -m scripts.export_policies

The checks in app/scanning/rules are the source. This writes everything about
them except their code to vigilcloud-database/seeds/security_policies.json.
"""

import json
from pathlib import Path

from app.scanning.rules import RULES

POLICIES = Path(__file__).parents[2] / "vigilcloud-database" / "seeds" / "security_policies.json"


def catalogue() -> str:
    policies = [
        {
            "id": rule.id,
            "provider": "aws",
            "title": rule.title,
            "category": rule.category,
            "resourceType": rule.resource_type,
            "controls": {"cis-aws-3.0.0": list(rule.controls)},
            "whyItMatters": rule.why_it_matters,
            "attackScenario": rule.attack_scenario,
            "impacts": list(rule.impacts),
            "exploitability": rule.exploitability,
            "fixSummary": rule.fix_summary,
            "fixSteps": list(rule.fix_steps),
            "effort": rule.effort,
        }
        for rule in RULES
    ]
    return json.dumps(policies, indent=2) + "\n"


if __name__ == "__main__":
    POLICIES.write_text(catalogue(), encoding="utf-8", newline="\n")
    print(f"Wrote {POLICIES}")
