// Command exchange-keygen creates an exchange's signing and encryption keyset in
// Vault when none exists, and prints the public half. It never overwrites a
// keyset, so it is safe to run on every start.
//
// Environment:
//
//	EXCHANGE_ID       exchange id, used as the keyset's key in Vault (required)
//
// The key id it creates has the form 1-<uuid>: handshake.py register files the
// signing key in the registry under that osid, which signatures name.
//	VAULT_ADDR        Vault address (required)
//	VAULT_KV_VERSION  v1 or v2 (default v2)
//	VAULT_PATH        path keysets are stored under (default: keymanager's)
//	VAULT_ROLE_ID     AppRole role id (required)
//	VAULT_SECRET_ID   AppRole secret id (required)
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/keymanager"
	vault "github.com/hashicorp/vault/api"
)

// publicKeys is what the command prints: never the private keys.
type publicKeys struct {
	ExchangeID       string `json:"exchangeId"`
	KeyID            string `json:"keyId"`
	SigningPublicKey string `json:"signingPublicKey"`
	EncrPublicKey    string `json:"encrPublicKey"`
	Created          bool   `json:"created"`
}

var getVaultClient = keymanager.GetVaultClient

func main() {
	out := flag.String("out", "", "also write the public keys as JSON to this file")
	flag.Parse()

	ctx := context.Background()
	keys, err := run(ctx, os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "exchange-keygen:", err)
		os.Exit(1)
	}
	if err := write(os.Stdout, keys); err != nil {
		fmt.Fprintln(os.Stderr, "exchange-keygen:", err)
		os.Exit(1)
	}
	if *out != "" {
		f, err := os.Create(*out)
		if err == nil {
			err = write(f, keys)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "exchange-keygen:", err)
			os.Exit(1)
		}
	}
}

func write(w io.Writer, keys *publicKeys) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(keys)
}

// run creates the keyset when absent and returns its public keys.
func run(ctx context.Context, getenv func(string) string) (*publicKeys, error) {
	id := getenv("EXCHANGE_ID")
	addr := getenv("VAULT_ADDR")
	if id == "" || addr == "" {
		return nil, errors.New("EXCHANGE_ID and VAULT_ADDR must be set")
	}
	cfg := &keymanager.Config{VaultAddr: addr, KVVersion: getenv("VAULT_KV_VERSION"), VaultPath: getenv("VAULT_PATH")}
	if cfg.KVVersion == "" {
		cfg.KVVersion = "v2"
	}
	if err := keymanager.ValidateCfg(cfg); err != nil {
		return nil, err
	}
	client, err := getVaultClient(ctx, addr)
	if err != nil {
		return nil, err
	}
	km := &keymanager.KeyMgr{VaultClient: client, KvVersion: cfg.KVVersion, SecretPath: cfg.VaultPath}

	exists, err := keysetExists(client, km.SecretPathFor(id), cfg.KVVersion)
	if err != nil {
		return nil, err
	}
	if exists {
		ks, err := km.Keyset(ctx, id)
		if err != nil {
			return nil, err
		}
		return &publicKeys{ExchangeID: id, KeyID: ks.UniqueKeyID, SigningPublicKey: ks.SigningPublic, EncrPublicKey: ks.EncrPublic}, nil
	}

	ks, err := km.GenerateKeyset()
	if err != nil {
		return nil, err
	}
	// The key id is the signing key's osid in our own registry, which a registry
	// record id takes the form 1-<uuid> of; registration files the key under it.
	ks.UniqueKeyID = registryKeyID(ks.UniqueKeyID)
	if err := km.InsertKeyset(ctx, id, ks); err != nil {
		return nil, err
	}
	return &publicKeys{ExchangeID: id, KeyID: ks.UniqueKeyID, SigningPublicKey: ks.SigningPublic, EncrPublicKey: ks.EncrPublic, Created: true}, nil
}

// keysetExists reports whether a keyset is stored at path. A KV v2 secret whose
// latest version is deleted reads back with no data and counts as absent.
func keysetExists(client *vault.Client, path, kvVersion string) (bool, error) {
	secret, err := client.Logical().Read(path)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", path, err)
	}
	if secret == nil || secret.Data == nil {
		return false, nil
	}
	if kvVersion == "v2" {
		data, _ := secret.Data["data"].(map[string]any)
		return len(data) > 0, nil
	}
	return true, nil
}

// registryKeyID returns id in the 1-<uuid> form of a registry record id.
func registryKeyID(id string) string {
	if strings.HasPrefix(id, "1-") {
		return id
	}
	return "1-" + id
}
