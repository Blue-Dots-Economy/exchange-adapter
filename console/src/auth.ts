import { UserManager, WebStorageStateStore, type User } from 'oidc-client-ts';

// What the Adapter serves at config.json.
export type ConsoleConfig = {
  exchangeId: string;
  authority: string;
  clientId: string;
  apiBase: string;
};

export async function loadConfig(): Promise<ConsoleConfig> {
  const res = await fetch(`${import.meta.env.BASE_URL}config.json`, { cache: 'no-store' });
  if (!res.ok) throw new Error(`config.json returned ${res.status}`);
  return res.json();
}

// The console signs in with Authorization Code and PKCE. Tokens stay in
// session storage, so closing the tab signs out.
export function createUserManager(cfg: ConsoleConfig): UserManager {
  const here = `${window.location.origin}${import.meta.env.BASE_URL}`;
  return new UserManager({
    authority: cfg.authority,
    client_id: cfg.clientId,
    redirect_uri: here,
    post_logout_redirect_uri: here,
    response_type: 'code',
    scope: 'openid profile',
    userStore: new WebStorageStateStore({ store: window.sessionStorage }),
    automaticSilentRenew: false,
  });
}

// signIn finishes a sign-in redirect if one is in the URL, else returns the
// signed-in user, else starts a sign-in.
export async function signIn(um: UserManager): Promise<User | null> {
  const params = new URLSearchParams(window.location.search);
  if (params.has('code') && params.has('state')) {
    const user = await um.signinRedirectCallback();
    window.history.replaceState({}, '', import.meta.env.BASE_URL);
    return user;
  }
  const user = await um.getUser();
  if (user && !user.expired) return user;
  await um.signinRedirect();
  return null;
}

export function realmRoles(user: User): string[] {
  const payload = user.access_token.split('.')[1] ?? '';
  try {
    const claims = JSON.parse(atob(payload.replace(/-/g, '+').replace(/_/g, '/')));
    return claims?.realm_access?.roles ?? [];
  } catch {
    return [];
  }
}
