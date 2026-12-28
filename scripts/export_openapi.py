"""Write the API contract that the frontend's types are generated from.

python -m scripts.export_openapi
"""

import json
from pathlib import Path

from app.main import create_app

OPENAPI = Path(__file__).parents[1] / "openapi.json"


def contract() -> str:
    return json.dumps(create_app().openapi(), indent=2) + "\n"


if __name__ == "__main__":
    OPENAPI.write_text(contract(), encoding="utf-8", newline="\n")
    print(f"Wrote {OPENAPI}")
