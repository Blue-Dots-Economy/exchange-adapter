package catalogcrawler

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn/catalog-core/pkg/catalog/crawlmanager"
)

// fakeKeyManager holds one keyset per subscriber, as Vault does.
type fakeKeyManager struct {
	sets  map[string]*model.Keyset
	err   error
	asked []string
}

func (k *fakeKeyManager) GenerateKeyset() (*model.Keyset, error)                    { return nil, nil }
func (k *fakeKeyManager) InsertKeyset(context.Context, string, *model.Keyset) error { return nil }
func (k *fakeKeyManager) DeleteKeyset(context.Context, string) error                { return nil }
func (k *fakeKeyManager) LookupNPKeys(context.Context, string, string) (string, string, error) {
	return "", "", nil
}
func (k *fakeKeyManager) Keyset(_ context.Context, id string) (*model.Keyset, error) {
	k.asked = append(k.asked, id)
	if k.err != nil {
		return nil, k.err
	}
	return k.sets[id], nil
}

func keyManagerCaller(t *testing.T, handler http.HandlerFunc) (*networkCaller, string) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	caller, err := newNetworkCaller(context.Background(), networkCallerConfig{
		networkID: ourNetwork, keysFromKeyManager: true, timeout: 2 * time.Second, pageSize: 10,
	}, quietLog())
	if err != nil {
		t.Fatalf("newNetworkCaller() with keys from the key manager: %v", err)
	}
	return caller, srv.URL
}

func TestTheCrawlSignsWithTheKeyManagersKeyset(t *testing.T) {
	t.Parallel()

	var auth string
	caller, url := keyManagerCaller(t, func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		answerCatalogs(0)(w, r)
	})
	km := &fakeKeyManager{sets: map[string]*model.Keyset{ourNetwork: {SigningPrivate: testKey(t), UniqueKeyID: "vault-key-7"}}}
	caller.useKeyManager(km)

	network := targetNetwork()
	network.DiscoveryURL = url
	if _, err := collectDiscover(caller, network); err != nil {
		t.Fatalf("discover(): %v", err)
	}
	if !strings.Contains(auth, `keyId="`+ourNetwork+`|vault-key-7|ed25519"`) {
		t.Errorf("Authorization = %q, want the key manager's key id", auth)
	}
	if len(km.asked) == 0 || km.asked[0] != ourNetwork {
		t.Errorf("keysets asked for %v, want this exchange's", km.asked)
	}
}

func TestACrawlWithoutKeysSendsNothing(t *testing.T) {
	t.Parallel()

	for name, km := range map[string]*fakeKeyManager{
		"none given":      nil,
		"key manager err": {err: errors.New("vault sealed")},
		"no keyset":       {sets: map[string]*model.Keyset{}},
	} {
		t.Run(name, func(t *testing.T) {
			sent := false
			caller, url := keyManagerCaller(t, func(w http.ResponseWriter, r *http.Request) {
				sent = true
				answerCatalogs(0)(w, r)
			})
			if km != nil {
				caller.useKeyManager(km)
			}
			network := targetNetwork()
			network.DiscoveryURL = url
			if _, err := collectDiscover(caller, network); err == nil {
				t.Error("discover() succeeded without a signing key")
			}
			if sent {
				t.Error("an unsigned discover was sent")
			}
		})
	}
}

func TestKeysComeFromOnePlace(t *testing.T) {
	t.Parallel()

	fromKM := federationOn()
	fromKM[cfgSigningKeyFrom] = signingKeyFromKeyManager
	if _, err := federationConfigFrom(fromKM); err == nil {
		t.Error("keys in config were accepted beside the key manager")
	}
	delete(fromKM, cfgSigningPrivateKey)
	delete(fromKM, cfgKeyID)
	cfg, err := federationConfigFrom(fromKM)
	if err != nil || !cfg.keysFromKeyManager {
		t.Errorf("federationConfigFrom() = %+v, %v; want keys from the key manager", cfg, err)
	}
	fromKM[cfgSigningKeyFrom] = "file"
	if _, err := federationConfigFrom(fromKM); err == nil {
		t.Error("an unknown signingKeyFrom was accepted")
	}
}

func TestStartRefusesACrawlThatCannotSign(t *testing.T) {
	t.Parallel()

	caller, _ := keyManagerCaller(t, answerCatalogs(0))
	c := &crawlerImpl{
		sched: NewScheduler(crawlmanager.Params{}, SchedulerConfig{}, quietLog()),
		crawl: &networkCrawl{caller: caller, log: quietLog()},
	}
	if err := c.Start(context.Background()); err == nil {
		t.Fatal("Start() succeeded with no key manager given")
	}
	c.UseKeyManager(&fakeKeyManager{})
	if err := c.Start(context.Background()); err != nil {
		t.Fatalf("Start() after UseKeyManager: %v", err)
	}
	_ = c.Stop()
}
