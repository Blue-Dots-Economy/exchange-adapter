#!/bin/sh
#
# Checks the exchange's own config. The code keeps its upstream names as
# defaults; config/exchange-adapter.yaml must override each user-facing one
# and must not itself carry a Beckn, OAN or ONIX name. The shared code must
# not carry a project's name either.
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
# tools and the adapter read (becknConstants, OAN_CA_DIR).
allowed='becknConstants:|"github\.com/beckn-one/beckn-onix/|OAN_CA_DIR='
for path in config/exchange-*.yaml deploy/exchange; do
	[ -e "$path" ] || continue
	if grep -rnIiE --exclude-dir=federation --exclude-dir=schemas "$names" "$path" | grep -vE "$allowed"; then
		fail "upstream name in $path"
	fi
done

# No project name in the shared code: the plugins, the generic config and the
# handshake toolbox are common to every exchange. A deployment's own names
# (its discover index, its network) belong in its deploy config.
project='bluedots|blue[ -]dots|signals[-_ ]?search|SIGNALS_'
for path in pkg cmd config/exchange-adapter.yaml \
	deploy/exchange/federation/handshake.py deploy/exchange/federation/exchange_commands.py \
	deploy/exchange/federation/test_exchange_commands.py; do
	[ -e "$path" ] || continue
	if grep -rnIiE "$project" "$path"; then
		fail "project name in $path"
	fi
done

# Each setting whose default is an upstream name must be set.
for key in serviceName metricNamePrefix; do
	grep -qE "^[[:space:]]*$key:[[:space:]]*\"?[a-z]" "$cfg" || fail "$cfg does not set $key"
done

exit "$status"
