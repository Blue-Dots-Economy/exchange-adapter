# Schema mapping tool

A local tool to build the mapping that lets one exchange store another
exchange's records in its own schema (R1.9): compare the two schemas, decide
each difference, generate the JSONata mapping, test it on the source's records,
save it where the target serves it, and sync.

```bash
cd <parent>/exchange-adapter
python3 tools/mapping-demo/serve.py            # http://localhost:8765
```

Needs the two local stacks running (signals-dpg
`local-setup/exchange-demo/EXCHANGE_DEMO_RUNBOOK.md`, steps 1–8). Sync works for
a source the target already admits.

| Step | What you do |
|---|---|
| 1. Schemas | Enter the link of each schema (e.g. `https://exchange-b.local/schemas/blue_dot/provider/job_posting_2.0/attributes.yaml`) or paste it (JSON or YAML). Links to `exchange-a.local` and `exchange-b.local` are fetched through the stacks' front doors. The source's records are loaded from its stack. |
| 2. Compare | The tool pairs fields by name, by label, and object sub-fields by label (e.g. `salary.min` → `salaryMin`), and matches values ignoring case and punctuation (`FULL_TIME` → `Full-time`). It lists what is left as decisions: click a field to choose its source and each value's target value. "Ask Claude to suggest" proposes the open ones. |
| 3. Mapping | The mapping file generated from step 2, editable |
| 4. Test | Each source record converted and checked against the target schema, field by field. A record can also be pasted. |
| 5. Save & sync | Writes `deploy/exchange/mappings/<target>/<source>/<item type>.yaml`, checks the target serves it, then restarts the target's Adapter and syncs. "Restore committed version" puts the committed file back. |

**Ask Claude** sends both schemas, the open questions and the values seen in
the source's records to the Anthropic API (`claude-opus-5-5`). It needs
`pip install anthropic` and credentials (`ANTHROPIC_API_KEY`, or `ant auth
login`) in the shell that starts the tool. Suggestions are marked ✦ and never
replace a choice you made.

The page runs the mapping with jsonata.js 2.3.3 (`jsonata.min.js`) and parses
YAML with js-yaml 4.1.0 (`js-yaml.min.js`); both MIT, licences beside them. Its
schema check follows signals-search's (`src/exchange/validate.ts`) for
top-level fields. The target's sync uses the Adapter's Go engine: step 5 shows
the real result.

Local tool only: the server listens on 127.0.0.1.
