"""Export JSON Schemas for every contract into schemas/.

The web team and other modules can build against these files without
importing Python code.

    python scripts/export_schemas.py          # write schemas/*.json
    python scripts/export_schemas.py --check  # fail if schemas/ is out of date (CI)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from darkwatch.contracts import ALL_CONTRACTS

SCHEMA_DIR = Path(__file__).resolve().parent.parent / "schemas"


def render() -> dict[str, str]:
    out: dict[str, str] = {}
    for model in ALL_CONTRACTS:
        schema = model.model_json_schema(mode="serialization")
        schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
        major = str(model.model_fields["contract_version"].default).split(".")[0]
        name = f"{model.__name__}.v{major}.schema.json"
        out[name] = json.dumps(schema, indent=2, sort_keys=True) + "\n"
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="only check, do not write")
    args = parser.parse_args()

    rendered = render()
    if args.check:
        stale = [
            name
            for name, text in rendered.items()
            if not (SCHEMA_DIR / name).exists()
            or (SCHEMA_DIR / name).read_text(encoding="utf-8") != text
        ]
        if stale:
            print("Out of date, run scripts/export_schemas.py:", ", ".join(stale))
            return 1
        print("schemas/ is up to date")
        return 0

    SCHEMA_DIR.mkdir(exist_ok=True)
    for name, text in rendered.items():
        (SCHEMA_DIR / name).write_text(text, encoding="utf-8")
        print("wrote", SCHEMA_DIR / name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
