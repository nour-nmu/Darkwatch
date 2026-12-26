"""Write the web API's OpenAPI description, from which the website's types are generated.

python scripts/export_openapi.py > frontend/openapi.json
"""

from __future__ import annotations

import json
import sys

from sqlalchemy.orm import sessionmaker

from darkwatch.web.app import create_app

if __name__ == "__main__":
    app = create_app(sessions=sessionmaker())  # nothing connects: only the routes are read
    json.dump(app.openapi(), sys.stdout, indent=2)
    sys.stdout.write("\n")
