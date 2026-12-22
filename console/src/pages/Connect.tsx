import { useState, type FormEvent } from 'react';
import type { Api, HandshakeRequest, Mapping, Preview } from '../api';
import { MappingFields } from '../mappings';
import { ErrorNote, Pack, useAction } from '../ui';

// Connect: read and verify another exchange's documents, pick the packs to
// copy from it and how to map them, and send it a request.
export function Connect({ api, onSent }: { api: Api; onSent: (r: HandshakeRequest) => void }) {
  const [domain, setDomain] = useState('');
  const [preview, setPreview] = useState<Preview | null>(null);
  const [packs, setPacks] = useState<string[]>([]);
  const [mappings, setMappings] = useState<Mapping[]>([]);
  const look = useAction();
  const send = useAction();

  const onPreview = (e: FormEvent) => {
    e.preventDefault();
    setPreview(null);
    setPacks([]);
    setMappings([]);
    look.run(async () => setPreview(await api.preview(domain.trim())));
  };
  const toggle = (pack: string) => {
    const next = packs.includes(pack) ? packs.filter((p) => p !== pack) : [...packs, pack];
    setPacks(next);
    setMappings(mappings.filter((m) => next.includes(m.schemaPack)));
  };
  const onSend = () =>
    preview &&
    send.run(async () => {
      onSent(await api.connect(preview.id, packs, mappings));
    });

  return (
    <section>
      <h2>Connect to another exchange</h2>
      <form onSubmit={onPreview} className="row">
        <label>
          Exchange id
          <input
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="exchange-b.example.org"
            required
            autoComplete="off"
          />
        </label>
        <button type="submit" disabled={look.busy || !domain.trim()}>
          {look.busy ? 'Checking…' : 'Check'}
        </button>
      </form>
      <ErrorNote message={look.error} />

      {preview ? (
        <>
          <h3>{preview.name}</h3>
          <p className="muted">Its signed documents were fetched and the signature verified.</p>
          <dl className="facts">
            <dt>Exchange id</dt>
            <dd>{preview.id}</dd>
            <dt>Operator</dt>
            <dd>{preview.operator}</dd>
            <dt>Status</dt>
            <dd>{preview.status}</dd>
            <dt>Key fingerprint (SHA-256)</dt>
            <dd>
              <code className="wrap">{preview.keyFingerprint}</code>
            </dd>
            <dt>Revision</dt>
            <dd>{preview.revision}</dd>
            <dt>Age-gated domains</dt>
            <dd>{preview.ageGatedDomains.length ? preview.ageGatedDomains.join(', ') : 'none'}</dd>
          </dl>
          <p>Compare the key fingerprint with the one the other exchange's Operator gives you before sending.</p>

          <h3>Packs to copy from it</h3>
          {preview.schemaPacks.length === 0 ? <p className="muted">It publishes no packs.</p> : null}
          <ul className="checks">
            {preview.schemaPacks.map((p) => (
              <li key={p}>
                <label>
                  <input type="checkbox" checked={packs.includes(p)} onChange={() => toggle(p)} /> <Pack url={p} />
                </label>
              </li>
            ))}
          </ul>

          {packs.length > 0 ? (
            <>
              <h3>Mappings</h3>
              <p className="muted">A pack in a schema this exchange does not have needs one of our schemas and a mapping file.</p>
              <MappingFields packs={packs} ownSchemas={preview.ownSchemas} value={mappings} onChange={setMappings} />
            </>
          ) : null}

          <ErrorNote message={send.error} />
          <div className="actions">
            <button onClick={onSend} disabled={send.busy || packs.length === 0 || preview.status !== 'Active'}>
              {send.busy ? 'Sending…' : 'Send request'}
            </button>
          </div>
        </>
      ) : null}
    </section>
  );
}
