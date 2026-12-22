import { useState } from 'react';
import type { Api, HandshakeRequest } from '../api';
import { ErrorNote, Pack, Packs, Status, When, useAction, useLoad } from '../ui';

// Requests: incoming requests waiting for this Operator, and every request
// sent or answered, with what was granted and whether it was delivered.
export function Requests({ api, onChanged }: { api: Api; onChanged?: () => void }) {
  const list = useLoad(() => api.requests(), [api]);
  const pending = (list.data ?? []).filter((r) => r.direction === 'incoming' && r.state === 'pending');
  const rest = (list.data ?? []).filter((r) => !(r.direction === 'incoming' && r.state === 'pending'));
  return (
    <section>
      <div className="row">
        <h2>Requests</h2>
        <button className="secondary" onClick={list.reload} disabled={list.loading}>
          Refresh
        </button>
      </div>
      <ErrorNote message={list.error} />

      <h3>Waiting for your approval</h3>
      {list.data && pending.length === 0 ? <p className="muted">No request is waiting.</p> : null}
      {pending.map((r) => (
        <Incoming
          key={r.requestId}
          api={api}
          request={r}
          onDone={() => {
            list.reload();
            onChanged?.();
          }}
        />
      ))}

      <h3>All requests</h3>
      {list.data && rest.length === 0 ? <p className="muted">None yet.</p> : null}
      {rest.length > 0 ? (
        <table>
          <thead>
            <tr>
              <th>Exchange</th>
              <th>Direction</th>
              <th>State</th>
              <th>Packs</th>
              <th>Issued</th>
              <th>Delivery</th>
            </tr>
          </thead>
          <tbody>
            {rest.map((r) => (
              <Row key={r.requestId} api={api} request={r} onDone={list.reload} />
            ))}
          </tbody>
        </table>
      ) : null}
    </section>
  );
}

function Incoming({ api, request, onDone }: { api: Api; request: HandshakeRequest; onDone: () => void }) {
  const [granted, setGranted] = useState<string[]>(request.schemaPacks);
  const action = useAction();
  const toggle = (p: string) => setGranted(granted.includes(p) ? granted.filter((x) => x !== p) : [...granted, p]);
  const approve = () =>
    action.run(async () => {
      await api.approve(request.requestId, granted);
      onDone();
    });
  const reject = () =>
    window.confirm(`Reject the request from ${request.peer}?`) &&
    action.run(async () => {
      await api.reject(request.requestId);
      onDone();
    });
  return (
    <div className="card" data-testid={`incoming-${request.requestId}`}>
      <p>
        <strong>{request.peer}</strong> asks to copy these packs from this exchange. Its signature was verified when the request
        arrived. Expires <When at={request.expiresAt} />.
      </p>
      <ul className="checks">
        {request.schemaPacks.map((p) => (
          <li key={p}>
            <label>
              <input type="checkbox" checked={granted.includes(p)} onChange={() => toggle(p)} /> <Pack url={p} />
            </label>
          </li>
        ))}
      </ul>
      <ErrorNote message={action.error} />
      <div className="actions">
        <button onClick={approve} disabled={action.busy || granted.length === 0}>
          Approve {granted.length < request.schemaPacks.length ? `${granted.length} of ${request.schemaPacks.length}` : ''}
        </button>
        <button className="danger" onClick={reject} disabled={action.busy}>
          Reject
        </button>
      </div>
    </div>
  );
}

function Row({ api, request: r, onDone }: { api: Api; request: HandshakeRequest; onDone: () => void }) {
  const action = useAction();
  const canResend =
    (r.direction === 'outgoing' && r.state === 'pending') || (r.direction === 'incoming' && (r.state === 'granted' || r.state === 'denied'));
  return (
    <tr>
      <td>{r.peer}</td>
      <td>{r.direction === 'outgoing' ? 'sent' : 'received'}</td>
      <td>
        <Status value={r.state} />
      </td>
      <td>
        <Packs urls={r.state === 'granted' ? r.grantedPacks : r.schemaPacks} />
      </td>
      <td>
        <When at={r.issuedAt} />
      </td>
      <td>
        {r.deliveryError ? <span className="error">{r.deliveryError}</span> : r.deliveredAt ? 'delivered' : '-'}
        {canResend && (r.deliveryError || !r.deliveredAt) ? (
          <button className="secondary small" disabled={action.busy} onClick={() => action.run(async () => { await api.resend(r.requestId); onDone(); })}>
            Resend
          </button>
        ) : null}
        <ErrorNote message={action.error} />
      </td>
    </tr>
  );
}
