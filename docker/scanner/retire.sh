#!/bin/sh
# Retire.js with the signature list from the image, so a scan works without internet.
exec /opt/retire/node_modules/.bin/retire --jsrepo /opt/retire/repository.json "$@"
