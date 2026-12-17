package keymanager

import (
	"context"
	"errors"
	"net/http"
	"sync"

	"github.com/beckn-one/beckn-onix/pkg/log"
	vault "github.com/hashicorp/vault/api"
)

// reloginMu keeps concurrent signers from logging in more than once when the
// token expires under all of them together.
var reloginMu sync.Mutex

// isPermissionDenied reports whether Vault rejected a request with 403, which is
// what an expired or revoked token gets.
func isPermissionDenied(err error) bool {
	var respErr *vault.ResponseError
	return errors.As(err, &respErr) && respErr.StatusCode == http.StatusForbidden
}

// relogin logs in to Vault again with AppRole and puts the new token on the
// existing client. The token from the first login is never renewed, so this is
// what keeps signing working after it expires.
func (km *KeyMgr) relogin(ctx context.Context) error {
	reloginMu.Lock()
	defer reloginMu.Unlock()

	fresh, err := getVaultClient(ctx, km.VaultClient.Address())
	if err != nil {
		log.Error(ctx, err, "Vault login again after a rejected token failed")
		return err
	}
	km.VaultClient.SetToken(fresh.Token())
	log.Info(ctx, "Logged in to Vault again after a rejected token")
	return nil
}

// SecretPathFor returns the Vault path the keyset for keyID is stored at.
func (km *KeyMgr) SecretPathFor(keyID string) string {
	return km.getSecretPath(keyID)
}
