import { StrictMode, useEffect, useMemo, useState } from 'react';
import { createRoot } from 'react-dom/client';
import type { User, UserManager } from 'oidc-client-ts';
import { createApi } from './api';
import { App } from './App';
import { createUserManager, loadConfig, realmRoles, signIn, type ConsoleConfig } from './auth';
import './styles.css';

const OPERATOR_ROLE = 'exchange_operator';

function Root() {
  const [cfg, setCfg] = useState<ConsoleConfig | null>(null);
  const [um, setUm] = useState<UserManager | null>(null);
  const [user, setUser] = useState<User | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    loadConfig()
      .then(async (c) => {
        const m = createUserManager(c);
        setCfg(c);
        setUm(m);
        setUser(await signIn(m));
      })
      .catch((e: Error) => setError(`Sign-in failed: ${e.message}`));
  }, []);

  const api = useMemo(
    () =>
      cfg && um
        ? createApi(
            cfg.apiBase,
            async () => (await um.getUser())?.access_token ?? null,
            () => void um.signinRedirect(),
          )
        : null,
    [cfg, um],
  );

  if (error) return <p className="error page">{error}</p>;
  if (!cfg || !um || !user || !api) return <p className="muted page">Signing in…</p>;
  const signOut = () => void um.signoutRedirect({ id_token_hint: user.id_token });
  if (!realmRoles(user).includes(OPERATOR_ROLE)) {
    return (
      <div className="page">
        <h1>Exchange console</h1>
        <p>
          {user.profile.preferred_username} is signed in, but does not have the {OPERATOR_ROLE} role. Ask an administrator of this
          instance's Keycloak to assign it.
        </p>
        <button onClick={signOut}>Sign out</button>
      </div>
    );
  }
  return <App api={api} exchangeId={cfg.exchangeId} operator={String(user.profile.preferred_username ?? user.profile.sub)} onSignOut={signOut} />;
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <Root />
  </StrictMode>,
);
