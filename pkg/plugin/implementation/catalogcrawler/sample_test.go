package catalogcrawler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/beckn-one/beckn-onix/pkg/model"
)

func TestASampleIsOneSignedRecordOfThePack(t *testing.T) {
	t.Parallel()

	var auth string
	var body map[string]any
	answer := `{"message":{"items":[{"item_id":"1"},{"item_id":"2"}],"meta":{"limit":1,"offset":0,"total":2}}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(srv.Close)

	km := &fakeKeyManager{sets: map[string]*model.Keyset{ourNetwork: {SigningPrivate: testKey(t), UniqueKeyID: "vault-key-7"}}}
	sampler, err := NewSampler(context.Background(), ourNetwork, km, 2*time.Second, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	network := targetNetwork()
	network.DiscoveryURL = srv.URL
	pack := network.SourcePacks()[0]

	got, err := sampler.Sample(context.Background(), network, pack)
	if err != nil || string(got) != `{"item_id":"1"}` {
		t.Fatalf("Sample() = %s, %v", got, err)
	}
	if !strings.Contains(auth, `keyId="`+ourNetwork+`|vault-key-7|ed25519"`) {
		t.Errorf("Authorization = %q, want the key manager's key", auth)
	}
	message, _ := body["message"].(map[string]any)
	page, _ := message["pagination"].(map[string]any)
	if page["limit"] != float64(1) || page["offset"] != float64(0) {
		t.Errorf("asked for page %v, want limit 1 offset 0", page)
	}
	ctxDoc, _ := body["context"].(map[string]any)
	if contexts, _ := ctxDoc["schemaContext"].([]any); len(contexts) != 1 {
		t.Errorf("schemaContext = %v, want the one pack asked for", ctxDoc["schemaContext"])
	}

	answer = `{"message":{"items":[],"meta":{"limit":1,"offset":0,"total":0}}}`
	if got, err = sampler.Sample(context.Background(), network, pack); err != nil || got != nil {
		t.Errorf("empty peer: Sample() = %s, %v; want nil, nil", got, err)
	}
	answer = `not json`
	if _, err = sampler.Sample(context.Background(), network, pack); err == nil {
		t.Error("an unreadable answer was taken as a sample")
	}
}
