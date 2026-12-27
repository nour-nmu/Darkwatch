#!/bin/sh
# Node for Vers: where the browser and the library that drives it are. The scan runs with an
# almost empty environment, so these cannot be set outside.
export NODE_PATH=/opt/playwright/node_modules
export VERS_BROWSER=/opt/browser/headless-shell
exec /usr/local/bin/node "$@"
