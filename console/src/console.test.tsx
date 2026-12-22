import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError, createApi, packLabel, type Api, type Exchange, type HandshakeRequest } from './api';
import { App } from './App';
import { Connect } from './pages/Connect';
import { ExchangeDetail } from './pages/ExchangeDetail';
import { Requests } from './pages/Requests';

const P2 = 'https://b.test/schemas/blue_dot/provider/job_posting_2.0/attributes.yaml';
const PR = 'https://b.test/schemas/blue_dot/seeker/profile_1.0/attributes.yaml';
const A1 = 'https://a.test/schemas/blue_dot/provider/job_posting_1.0/attributes.yaml';
const M = 'https://a.test/mappings/b.test/job_posting_2.0.yaml';

const exchangeB: Exchange = {
  id: 'b.test',
  name: 'Exchange B',
  status: 'active',
  source: [P2],
  requester: [],
  schemaMappings: [{ schemaPack: P2, mapTo: A1, mapping: M }],
  descriptorRevision: 2,
  keyFingerprint: 'abc123',
};

function fakeApi(over: Partial<Api> = {}): Api {
  const base: Api = {
    exchanges: vi.fn().mockResolvedValue([exchangeB]),
    exchange: vi.fn().mockResolvedValue(exchangeB),
    preview: vi.fn().mockResolvedValue({
      id: 'b.test', name: 'Exchange B', operator: 'Operator B', status: 'Active', revision: 2, keyFingerprint: 'abc123',
      schemaPacks: [P2, PR], ageGatedDomains: [], operatingProfile: ['BlueDots/v0.1'], ownSchemas: [A1],
    }),
    connect: vi.fn().mockResolvedValue({}),
    suspend: vi.fn().mockResolvedValue({ deleted: 4 }),
    resume: vi.fn().mockResolvedValue({}),
    setMappings: vi.fn().mockResolvedValue(exchangeB),
    remove: vi.fn().mockResolvedValue({ deleted: 4 }),
    requests: vi.fn().mockResolvedValue([]),
    approve: vi.fn().mockResolvedValue({}),
    reject: vi.fn().mockResolvedValue({}),
    resend: vi.fn().mockResolvedValue({}),
    events: vi.fn().mockResolvedValue([
      { exchangeId: 'b.test', action: 'accepted_received', actor: 'peer', statusBefore: 'absent', statusAfter: 'active', result: 'ok', time: '2026-12-22T08:00:27Z' },
    ]),
  };
  return { ...base, ...over };
}

afterEach(() => vi.restoreAllMocks());

describe('Exchanges', () => {
  it('lists peers and opens one', async () => {
    const api = fakeApi();
    render(<App api={api} exchangeId="a.test" operator="operator-a" onSignOut={() => {}} />);
    expect(await screen.findByText('Exchange B')).toBeInTheDocument();
    expect(screen.getByText('blue_dot/provider/job_posting_2.0')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Open' }));
    expect(await screen.findByText('Key fingerprint (SHA-256)')).toBeInTheDocument();
    expect(api.exchange).toHaveBeenCalledWith('b.test');
  });
});

describe('ExchangeDetail', () => {
  it('suspends after confirmation and shows what was deleted', async () => {
    const api = fakeApi();
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    render(<ExchangeDetail api={api} id="b.test" onBack={() => {}} />);
    await userEvent.click(await screen.findByRole('button', { name: 'Suspend' }));
    expect(api.suspend).toHaveBeenCalledWith('b.test');
    expect(await screen.findByText('Suspended. 4 copied record(s) deleted.')).toBeInTheDocument();
  });

  it('does nothing when the Operator cancels a remove', async () => {
    const api = fakeApi();
    vi.spyOn(window, 'confirm').mockReturnValue(false);
    render(<ExchangeDetail api={api} id="b.test" onBack={() => {}} />);
    await userEvent.click(await screen.findByRole('button', { name: 'Remove' }));
    expect(api.remove).not.toHaveBeenCalled();
  });

  it('offers resume, not suspend, for a suspended exchange', async () => {
    const api = fakeApi({ exchange: vi.fn().mockResolvedValue({ ...exchangeB, status: 'suspended' }) });
    render(<ExchangeDetail api={api} id="b.test" onBack={() => {}} />);
    await userEvent.click(await screen.findByRole('button', { name: 'Resume' }));
    expect(api.resume).toHaveBeenCalledWith('b.test');
    expect(screen.queryByRole('button', { name: 'Suspend' })).not.toBeInTheDocument();
  });

  it('changes a mapping file', async () => {
    const api = fakeApi();
    render(<ExchangeDetail api={api} id="b.test" onBack={() => {}} />);
    await userEvent.click(await screen.findByRole('button', { name: 'Change mappings' }));
    const file = screen.getByLabelText('Mapping file for blue_dot/provider/job_posting_2.0');
    await userEvent.clear(file);
    await userEvent.type(file, 'https://a.test/mappings/b.test/job_posting_2.0_v2.yaml');
    await userEvent.click(screen.getByRole('button', { name: 'Save mappings' }));
    expect(api.setMappings).toHaveBeenCalledWith('b.test', [
      { schemaPack: P2, mapTo: A1, mapping: 'https://a.test/mappings/b.test/job_posting_2.0_v2.yaml' },
    ]);
  });

  it('shows the history and an API error', async () => {
    const api = fakeApi({ suspend: vi.fn().mockRejectedValue(new ApiError(409, 'CONFLICT', 'b.test is suspended, not active')) });
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    render(<ExchangeDetail api={api} id="b.test" onBack={() => {}} />);
    expect(await screen.findByText('accepted received')).toBeInTheDocument();
    expect(screen.getByText('b.test (message)')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Suspend' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('b.test is suspended, not active');
  });
});

describe('Connect', () => {
  it('checks the exchange, then sends a request with the chosen packs and mapping', async () => {
    const api = fakeApi();
    const onSent = vi.fn();
    render(<Connect api={api} onSent={onSent} />);
    await userEvent.type(screen.getByLabelText('Exchange id'), 'b.test');
    await userEvent.click(screen.getByRole('button', { name: 'Check' }));
    expect(await screen.findByText('Operator B')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Send request' })).toBeDisabled();
    await userEvent.click(screen.getByRole('checkbox', { name: /job_posting_2.0/ }));
    await userEvent.selectOptions(screen.getByLabelText('Our schema for blue_dot/provider/job_posting_2.0'), A1);
    await userEvent.type(screen.getByLabelText('Mapping file for blue_dot/provider/job_posting_2.0'), M);
    await userEvent.click(screen.getByRole('button', { name: 'Send request' }));
    expect(api.connect).toHaveBeenCalledWith('b.test', [P2], [{ schemaPack: P2, mapTo: A1, mapping: M }]);
    await waitFor(() => expect(onSent).toHaveBeenCalled());
  });

  it('shows why an exchange could not be checked', async () => {
    const api = fakeApi({ preview: vi.fn().mockRejectedValue(new ApiError(502, 'PEER_UNVERIFIED', 'signature does not verify')) });
    render(<Connect api={api} onSent={() => {}} />);
    await userEvent.type(screen.getByLabelText('Exchange id'), 'b.test');
    await userEvent.click(screen.getByRole('button', { name: 'Check' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('signature does not verify');
  });
});

const incoming: HandshakeRequest = {
  requestId: '91d03db4-c241-4b19-96e4-746789aa3f83', peer: 'a.test', direction: 'incoming', state: 'pending',
  schemaPacks: [P2, PR], grantedPacks: [], mappings: [], issuedAt: '2026-12-22T08:00:15Z', expiresAt: '2026-12-29T08:00:15Z',
};

describe('Requests', () => {
  it('approves some of the packs asked for', async () => {
    const api = fakeApi({ requests: vi.fn().mockResolvedValue([incoming]) });
    render(<Requests api={api} />);
    const card = await screen.findByTestId(`incoming-${incoming.requestId}`);
    await userEvent.click(within(card).getByRole('checkbox', { name: /profile_1.0/ }));
    await userEvent.click(within(card).getByRole('button', { name: /Approve 1 of 2/ }));
    expect(api.approve).toHaveBeenCalledWith(incoming.requestId, [P2]);
  });

  it('rejects after confirmation', async () => {
    const api = fakeApi({ requests: vi.fn().mockResolvedValue([incoming]) });
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    render(<Requests api={api} />);
    await userEvent.click(await screen.findByRole('button', { name: 'Reject' }));
    expect(api.reject).toHaveBeenCalledWith(incoming.requestId);
  });

  it('resends a request that was not delivered', async () => {
    const failed: HandshakeRequest = { ...incoming, direction: 'outgoing', peer: 'b.test', deliveryError: 'connection refused' };
    const api = fakeApi({ requests: vi.fn().mockResolvedValue([failed]) });
    render(<Requests api={api} />);
    expect(await screen.findByText('connection refused')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Resend' }));
    expect(api.resend).toHaveBeenCalledWith(incoming.requestId);
  });
});

describe('createApi', () => {
  it('sends the bearer token and reports API errors', async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ error: 'FORBIDDEN', message: 'the exchange_operator role is required' }), { status: 403 }));
    vi.stubGlobal('fetch', fetchMock);
    const onUnauthorized = vi.fn();
    const api = createApi('/api', async () => 'tok', onUnauthorized);
    await expect(api.exchanges()).rejects.toThrow('the exchange_operator role is required');
    expect(fetchMock.mock.calls[0][1].headers.Authorization).toBe('Bearer tok');
    expect(onUnauthorized).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  it('signs in again on 401', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('{}', { status: 401 })));
    const onUnauthorized = vi.fn();
    await expect(createApi('/api', async () => null, onUnauthorized).exchanges()).rejects.toBeInstanceOf(ApiError);
    expect(onUnauthorized).toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  it('shortens pack URLs', () => {
    expect(packLabel(P2)).toBe('blue_dot/provider/job_posting_2.0');
    expect(packLabel('https://x/other')).toBe('https://x/other');
  });
});
