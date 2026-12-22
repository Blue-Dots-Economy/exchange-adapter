// The Operator APIs (/exchange/v1/operator/*) as the console calls them.

export type Mapping = { schemaPack: string; mapTo: string; mapping?: string };

export type Exchange = {
  id: string;
  name: string;
  status: 'active' | 'suspended' | 'inactive';
  source: string[];
  requester: string[];
  schemaMappings: Mapping[];
  descriptorRevision?: number;
  keyFingerprint?: string;
};

export type Preview = {
  id: string;
  name: string;
  operator: string;
  status: string;
  revision: number;
  keyFingerprint: string;
  schemaPacks: string[];
  ageGatedDomains: string[];
  operatingProfile: string[];
  ownSchemas: string[];
};

export type HandshakeRequest = {
  requestId: string;
  peer: string;
  direction: 'incoming' | 'outgoing';
  state: 'pending' | 'granted' | 'denied' | 'expired';
  schemaPacks: string[];
  grantedPacks: string[];
  mappings: Mapping[];
  issuedAt: string;
  expiresAt: string;
  deliveredAt?: string;
  deliveryError?: string;
};

export type HandshakeEvent = {
  exchangeId: string;
  requestId?: string;
  action: string;
  actor: string;
  statusBefore?: string;
  statusAfter?: string;
  schemaPacks?: string[];
  result: 'ok' | 'error';
  error?: string;
  time: string;
};

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

export type Api = ReturnType<typeof createApi>;

// createApi calls the Operator APIs at base with the token getToken returns.
// onUnauthorized runs on a 401, to sign in again.
export function createApi(base: string, getToken: () => Promise<string | null>, onUnauthorized: () => void) {
  async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
    const token = await getToken();
    const res = await fetch(base + path, {
      method,
      headers: {
        Accept: 'application/json',
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (res.status === 401) onUnauthorized();
      throw new ApiError(res.status, data.error ?? 'ERROR', data.message ?? res.statusText);
    }
    return data as T;
  }
  const id = encodeURIComponent;
  return {
    exchanges: () => call<Exchange[]>('GET', '/exchanges'),
    exchange: (exchangeId: string) => call<Exchange>('GET', `/exchanges/${id(exchangeId)}`),
    preview: (domain: string) => call<Preview>('POST', '/exchanges/preview', { domain }),
    connect: (domain: string, schemaPacks: string[], mappings: Mapping[]) =>
      call<HandshakeRequest>('POST', '/exchanges', { domain, schemaPacks, mappings }),
    suspend: (exchangeId: string) => call<{ deleted: number }>('POST', `/exchanges/${id(exchangeId)}/suspend`),
    resume: (exchangeId: string) => call<unknown>('POST', `/exchanges/${id(exchangeId)}/resume`),
    setMappings: (exchangeId: string, mappings: Mapping[]) =>
      call<Exchange>('PUT', `/exchanges/${id(exchangeId)}/mappings`, { mappings }),
    remove: (exchangeId: string) => call<{ deleted: number }>('DELETE', `/exchanges/${id(exchangeId)}`),
    requests: (direction?: 'incoming' | 'outgoing') =>
      call<HandshakeRequest[]>('GET', `/requests${direction ? `?direction=${direction}` : ''}`),
    approve: (requestId: string, schemaPacks: string[]) =>
      call<HandshakeRequest>('POST', `/requests/${id(requestId)}/approve`, { schemaPacks }),
    reject: (requestId: string) => call<HandshakeRequest>('POST', `/requests/${id(requestId)}/reject`),
    resend: (requestId: string) => call<HandshakeRequest>('POST', `/requests/${id(requestId)}/resend`),
    events: (exchangeId?: string) =>
      call<HandshakeEvent[]>('GET', `/events${exchangeId ? `?exchangeId=${id(exchangeId)}` : ''}`),
  };
}

// packLabel shortens a schema pack URL to <network>/<domain>/<item type>.
export function packLabel(url: string): string {
  const m = /\/schemas\/([^/]+)\/([^/]+)\/([^/]+)\//.exec(url);
  return m ? `${m[1]}/${m[2]}/${m[3]}` : url;
}
