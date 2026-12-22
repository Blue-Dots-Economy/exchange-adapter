import type { Api } from '../api';
import { ErrorNote, Packs, Status, useLoad } from '../ui';

export function Exchanges({ api, onOpen }: { api: Api; onOpen: (id: string) => void }) {
  const { data, error, loading, reload } = useLoad(() => api.exchanges(), [api]);
  return (
    <section>
      <div className="row">
        <h2>Exchanges</h2>
        <button className="secondary" onClick={reload} disabled={loading}>
          Refresh
        </button>
      </div>
      <ErrorNote message={error} />
      {loading && !data ? <p className="muted">Loading…</p> : null}
      {data && data.length === 0 ? <p className="muted">No other exchange is connected. Use Connect to send a request.</p> : null}
      {data && data.length > 0 ? (
        <table>
          <thead>
            <tr>
              <th>Exchange</th>
              <th>Status</th>
              <th>We copy from it</th>
              <th>It copies from us</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {data.map((x) => (
              <tr key={x.id}>
                <td>
                  <strong>{x.name}</strong>
                  <div className="muted">{x.id}</div>
                </td>
                <td>
                  <Status value={x.status} />
                </td>
                <td>
                  <Packs urls={x.source} />
                </td>
                <td>
                  <Packs urls={x.requester} />
                </td>
                <td>
                  <button className="secondary" onClick={() => onOpen(x.id)}>
                    Open
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
    </section>
  );
}
