#!/bin/sh
#
# Checks the exchange's own config. The code keeps its upstream names as
# defaults; config/exchange-adapter.yaml must override each user-facing one
# and must not itself carry a Beckn, OAN or ONIX name.
#
# Run from the repository root: make check-names

set -eu

cfg=config/exchange-adapter.yaml
names='beckn|onix|openagrinet|(^|[^a-z])oan([^a-z]|$)'
status=0

fail() {
	echo "check-names: $1" >&2
	status=1
}

[ -f "$cfg" ] || { echo "check-names: $cfg not found" >&2; exit 1; }

# No upstream name in the exchange's config or deploy files. Skipped: the
# files copied from OpenAgriNet (deploy/exchange/federation, the registry
# schemas; see federation/SOURCE), whose internal names stay as copied.
# Allowed: Go import paths (the module path is upstream's), names the copied
# tools and the adapter read (becknConstants, OAN_CA_DIR), and the Beckn v2
# message format named in the operating profile.
allowed='becknConstants:|"github\.com/beckn-one/beckn-onix/|OAN_CA_DIR=|HANDSHAKE_OPERATING_PROFILE: BlueDots/v[0-9.]+,Beckn/v2$'
for path in config/exchange-*.yaml deploy/exchange; do
	[ -e "$path" ] || continue
	if grep -rnIiE --exclude-dir=federation --exclude-dir=schemas "$names" "$path" | grep -vE "$allowed"; then
		fail "upstream name in $path"
	fi
done

# Each setting whose default is an upstream name must be set.
for key in serviceName metricNamePrefix; do
	grep -qE "^[[:space:]]*$key:[[:space:]]*\"?[a-z]" "$cfg" || fail "$cfg does not set $key"
done

exit "$status"
