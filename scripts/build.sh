#!/bin/sh
# Check the route architecture, then build every route component into
# petal/safe/. The release workflow runs this with PETAL_BIN set to the CLI it
# built; elsewhere scripts/petal.sh runs the CLI of this Petal's SDK release.
set -eu
"$(dirname -- "$0")/check-route-architecture.sh"
exec "$(dirname -- "$0")/petal.sh" build
