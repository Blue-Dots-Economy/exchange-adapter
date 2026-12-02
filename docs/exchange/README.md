# Blue Dots Exchange Adapter

## What this is

This repository is a fork of the OAN network adapter
([OpenAgriNet/network-adapter](https://github.com/OpenAgriNet/network-adapter)),
used as the Blue Dots exchange adapter. The code is upstream's. The names a user
or operator sees (health response, metrics, telemetry) come from
`config/exchange-adapter.yaml`, so the code keeps upstream's names as defaults.

## Run it

Build the image (binary and plugins):

```sh
make docker
```

Start it with the exchange config:

```sh
docker run --rm -p 8081:8081 \
  -v "$PWD/config:/app/config:ro" \
  -e CONFIG_FILE=/app/config/exchange-adapter.yaml \
  network-adapter:dev
```

Check it is up:

```sh
curl -s localhost:8081/health
# {"status":"ok","service":"bluedots-exchange-adapter",...}
```

The config has no modules yet, so `/health` is the only endpoint. Signing,
verification and the receiver endpoint come with R1.1.

## Exchange settings

| Setting | Where in the config | Upstream default | Exchange value | What it changes |
|---|---|---|---|---|
| `serviceName` | top level | `beckn-adapter` | `bluedots-exchange-adapter` | `service` in the `/health` response |
| `serviceName` | `plugins.otelsetup.config` | `beckn-onix` | `bluedots-exchange-adapter` | `service.name` on metrics and traces |
| `metricNamePrefix` | `plugins.otelsetup.config` | empty (names unchanged) | `exchange` | `onix_*` and `beckn_*` metrics are exported as `exchange_*` |
| `namespace` | a module's `payloadStore.config` | `onix` | `exchange` | Redis key prefix `payload:<namespace>:…` |

With a setting left out, the adapter behaves exactly as upstream.

## Working with upstream

- Do not delete, move or rename upstream files. A file we delete conflicts
  every time upstream edits it.
- When a new user-facing name carries Beckn, OAN or ONIX, add a setting with
  upstream's value as the default, and set our value in
  `config/exchange-adapter.yaml`.
- Keep internal names (Go module path, packages, identifiers, comments, log
  text) as upstream has them.
- Put exchange files in their own places: `config/exchange-*.yaml`,
  `deploy/exchange/`, `docs/exchange/`.
- Run `make check-names` before committing. It fails when the exchange config
  or deploy files contain `beckn`, `oan` or `onix`, or when the config does not
  set `serviceName` and `metricNamePrefix`. CI runs it too.

## Upstream docs

For everything else, see upstream's docs in the repository root:

- [README.md](../../README.md): overview and architecture
- [SETUP.md](../../SETUP.md): setting up a deployment
- [CONFIG.md](../../CONFIG.md): every config key
