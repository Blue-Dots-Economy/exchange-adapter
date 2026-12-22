import { useState } from 'react';
import type { Api, Exchange, Mapping } from '../api';
import { MappingFields } from '../mappings';
import { ErrorNote, Pack, Packs, Status, When, useAction, useLoad } from '../ui';

export function ExchangeDetail({ api, id, onBack }: { api: Api; id: string; onBack: () => void }) {
  const ex = useLoad(() => api.exchange(id), [api, id]);
  const events = useLoad(() => api.events(id), [api, id]);
  const action = useAction();
  const [note, setNote] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);

  const after = (msg: string) => {
    setNote(msg);
    ex.reload();
    events.reload();
  };
  const suspend = () =>
    window.confirm(`Suspend ${id}? All traffic with it stops, and the records copied from it are deleted. Resume restores the agreement.`) &&
    action.run(async () => {
      const r = await api.suspend(id);
      after(`Suspended. ${r.deleted} copied record(s) deleted.`);
    });
  const resume = () =>
    action.run(async () => {
      await api.resume(id);
      after('Resumed. Records are copied again at the next sync.');
    });
  const remove = () =>
    window.confirm(`Remove ${id}? Its agreement and the records copied from it are deleted. Connecting again starts with a new request.`) &&
    action.run(async () => {
      const r = await api.remove(id);
      setNote(`Removed. ${r.deleted} copied record(s) deleted.`);
      onBack();
    });

  const x = ex.data;
  return (
    <section>
      <button className="link" onClick={onBack}>
        ← Exchanges
      </button>
      <ErrorNote message={ex.error} />
      {x ? (
        <>
          <div className="row">
            <h2>
              {x.name} <Status value={x.status} />
            </h2>
          </div>
          <dl className="facts">
            <dt>Exchange id</dt>
            <dd>{x.id}</dd>
            <dt>Key fingerprint (SHA-256)</dt>
            <dd>
              <code className="wrap">{x.keyFingerprint || '-'}</code>
            </dd>
            <dt>Descriptor revision</dt>
            <dd>{x.descriptorRevision ?? '-'}</dd>
            <dt>We copy from it</dt>
            <dd>
              <Packs urls={x.source} />
            </dd>
            <dt>It copies from us</dt>
            <dd>
              <Packs urls={x.requester} />
            </dd>
          </dl>

          {x.source.length > 0 ? (
            <Mappings api={api} exchange={x} editing={editing} setEditing={setEditing} onSaved={() => after('Mappings saved. They apply at the next sync.')} />
          ) : null}

          <ErrorNote message={action.error} />
          {note ? <p className="note">{note}</p> : null}
          <div className="actions">
            {x.status === 'active' ? (
              <button onClick={suspend} disabled={action.busy}>
                Suspend
              </button>
            ) : null}
            {x.status === 'suspended' ? (
              <button onClick={resume} disabled={action.busy}>
                Resume
              </button>
            ) : null}
            <button className="danger" onClick={remove} disabled={action.busy}>
              Remove
            </button>
          </div>
        </>
      ) : null}

      <h3>History</h3>
      <ErrorNote message={events.error} />
      {events.data && events.data.length > 0 ? (
        <table>
          <thead>
            <tr>
              <th>Time</th>
              <th>Action</th>
              <th>By</th>
              <th>Status</th>
              <th>Result</th>
            </tr>
          </thead>
          <tbody>
            {events.data.map((e, i) => (
              <tr key={i}>
                <td>
                  <When at={e.time} />
                </td>
                <td>{e.action.replace('_', ' ')}</td>
                <td>{e.actor === 'peer' ? `${id} (message)` : e.actor}</td>
                <td>{e.statusBefore || e.statusAfter ? `${e.statusBefore ?? '-'} → ${e.statusAfter ?? '-'}` : '-'}</td>
                <td>{e.result === 'ok' ? 'ok' : <span className="error">{e.error}</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p className="muted">No changes recorded.</p>
      )}
    </section>
  );
}

function Mappings({
  api,
  exchange,
  editing,
  setEditing,
  onSaved,
}: {
  api: Api;
  exchange: Exchange;
  editing: boolean;
  setEditing: (v: boolean) => void;
  onSaved: () => void;
}) {
  const own = useLoad(() => (editing ? api.preview(exchange.id).then((p) => p.ownSchemas) : Promise.resolve([] as string[])), [api, exchange.id, editing]);
  const [draft, setDraft] = useState<Mapping[]>(exchange.schemaMappings);
  const save = useAction();

  if (!editing) {
    return (
      <>
        <h3>Mappings</h3>
        {exchange.schemaMappings.length === 0 ? (
          <p className="muted">None: copied records keep their own schema.</p>
        ) : (
          <ul className="mappings">
            {exchange.schemaMappings.map((m) => (
              <li key={m.schemaPack}>
                <Pack url={m.schemaPack} /> → <Pack url={m.mapTo} />
                {m.mapping ? (
                  <>
                    {' '}
                    with <code className="wrap">{m.mapping}</code>
                  </>
                ) : null}
              </li>
            ))}
          </ul>
        )}
        <button
          className="secondary"
          onClick={() => {
            setDraft(exchange.schemaMappings);
            setEditing(true);
          }}
        >
          Change mappings
        </button>
      </>
    );
  }
  return (
    <>
      <h3>Change mappings</h3>
      <ErrorNote message={own.error} />
      <MappingFields packs={exchange.source} ownSchemas={own.data ?? []} value={draft} onChange={setDraft} />
      <ErrorNote message={save.error} />
      <div className="actions">
        <button
          disabled={save.busy}
          onClick={() =>
            save.run(async () => {
              await api.setMappings(exchange.id, draft);
              setEditing(false);
              onSaved();
            })
          }
        >
          Save mappings
        </button>
        <button className="secondary" onClick={() => setEditing(false)}>
          Cancel
        </button>
      </div>
    </>
  );
}
