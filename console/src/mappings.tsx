import { packLabel, type Mapping } from './api';
import { Pack } from './ui';

// MappingFields edits one optional mapping per pack: the schema of ours a
// pack's records convert to, and the mapping file that converts them.
export function MappingFields({
  packs,
  ownSchemas,
  value,
  onChange,
}: {
  packs: string[];
  ownSchemas: string[];
  value: Mapping[];
  onChange: (m: Mapping[]) => void;
}) {
  const byPack = new Map(value.map((m) => [m.schemaPack, m]));
  const set = (pack: string, next: Mapping | null) => {
    const rest = value.filter((m) => m.schemaPack !== pack);
    onChange(next ? [...rest, next] : rest);
  };
  return (
    <table>
      <thead>
        <tr>
          <th>Their pack</th>
          <th>Our schema</th>
          <th>Mapping file (https)</th>
        </tr>
      </thead>
      <tbody>
        {packs.map((pack) => {
          const m = byPack.get(pack);
          const targets = m && !ownSchemas.includes(m.mapTo) ? [m.mapTo, ...ownSchemas] : ownSchemas;
          return (
            <tr key={pack}>
              <td>
                <Pack url={pack} />
              </td>
              <td>
                <select
                  aria-label={`Our schema for ${packLabel(pack)}`}
                  value={m?.mapTo ?? ''}
                  onChange={(e) => set(pack, e.target.value ? { schemaPack: pack, mapTo: e.target.value, mapping: m?.mapping } : null)}
                >
                  <option value="">No mapping (same schema)</option>
                  {targets.map((s) => (
                    <option key={s} value={s}>
                      {packLabel(s)}
                    </option>
                  ))}
                </select>
              </td>
              <td>
                <input
                  aria-label={`Mapping file for ${packLabel(pack)}`}
                  type="url"
                  placeholder="https://…/mappings/…yaml"
                  disabled={!m}
                  value={m?.mapping ?? ''}
                  onChange={(e) => m && set(pack, { ...m, mapping: e.target.value || undefined })}
                />
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}
