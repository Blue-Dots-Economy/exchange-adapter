import { useState } from 'react';
import type { Api } from './api';
import { Connect } from './pages/Connect';
import { ExchangeDetail } from './pages/ExchangeDetail';
import { Exchanges } from './pages/Exchanges';
import { Requests } from './pages/Requests';

type View = { page: 'exchanges' } | { page: 'exchange'; id: string } | { page: 'requests' } | { page: 'connect' };

export function App({ api, exchangeId, operator, onSignOut }: { api: Api; exchangeId: string; operator: string; onSignOut: () => void }) {
  const [view, setView] = useState<View>({ page: 'exchanges' });
  const tab = (page: 'exchanges' | 'requests' | 'connect', label: string) => (
    <button
      role="tab"
      aria-selected={view.page === page || (page === 'exchanges' && view.page === 'exchange')}
      className="tab"
      onClick={() => setView({ page } as View)}
    >
      {label}
    </button>
  );
  return (
    <>
      <header>
        <div>
          <h1>Exchange console</h1>
          <span className="muted">{exchangeId}</span>
        </div>
        <div className="who">
          <span>{operator}</span>
          <button className="secondary" onClick={onSignOut}>
            Sign out
          </button>
        </div>
      </header>
      <nav role="tablist">
        {tab('exchanges', 'Exchanges')}
        {tab('requests', 'Requests')}
        {tab('connect', 'Connect')}
      </nav>
      <main>
        {view.page === 'exchanges' ? <Exchanges api={api} onOpen={(id) => setView({ page: 'exchange', id })} /> : null}
        {view.page === 'exchange' ? <ExchangeDetail api={api} id={view.id} onBack={() => setView({ page: 'exchanges' })} /> : null}
        {view.page === 'requests' ? <Requests api={api} /> : null}
        {view.page === 'connect' ? <Connect api={api} onSent={() => setView({ page: 'requests' })} /> : null}
      </main>
    </>
  );
}
