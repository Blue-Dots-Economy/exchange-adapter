package sunbirdRegistry

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/beckn-one/beckn-onix/pkg/model"
)

func TestKeyMatches(t *testing.T) {
	k := key{OSID: "1-osid", KeyID: "uk-1"}
	tests := []struct {
		id   string
		want bool
	}{
		{"uk-1", true},
		{"1-osid", true},
		{"other", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := k.matches(tt.id); got != tt.want {
			t.Errorf("matches(%q) = %v, want %v", tt.id, got, tt.want)
		}
	}
	if (key{}).matches("") {
		t.Error("an empty key id matched a key with no ids")
	}
	encr := key{OSID: "1-encr", KeyID: "uk-1", Use: "encr"}
	if encr.matches("uk-1") {
		t.Error("an encryption key matched on the keyId it shares with the signing key")
	}
	if !encr.matches("1-encr") {
		t.Error("an encryption key no longer matches on its osid")
	}
}

// TestLookupSkipsEncryptionKeyWithSharedKeyID: the record lists the encryption
// key first, carrying the same keyId as the signing key.
func TestLookupSkipsEncryptionKeyWithSharedKeyID(t *testing.T) {
	t.Parallel()

	record := activeRecord()
	record.Keys[0].KeyID = "uk-signer-1"
	encr := record.Keys[0]
	encr.OSID = "1-encr"
	encr.Use = "encr"
	encr.Value = "base64:encr"
	record.Keys = []key{encr, record.Keys[0]}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, recordJSON(t, record))
	}))
	defer srv.Close()

	results, err := newTestClient(t, srv.URL, nil).Lookup(context.Background(), &model.Subscription{
		Subscriber: model.Subscriber{SubscriberID: testParticipantID},
		KeyID:      "uk-signer-1",
	})
	if err != nil {
		t.Fatalf("Lookup() returned an unexpected error: %v", err)
	}
	if len(results) != 1 || results[0].SigningPublicKey != testPublicKey {
		t.Fatalf("expected the signing key, got %+v", results)
	}
}

// TestLookupResolvesByKeyID: a signer sends its own key id, which the record
// carries as keyId, not the registry-assigned osid.
func TestLookupResolvesByKeyID(t *testing.T) {
	t.Parallel()

	record := activeRecord()
	record.Keys[0].KeyID = "uk-signer-1"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, recordJSON(t, record))
	}))
	defer srv.Close()

	results, err := newTestClient(t, srv.URL, nil).Lookup(context.Background(), &model.Subscription{
		Subscriber: model.Subscriber{SubscriberID: testParticipantID},
		KeyID:      "uk-signer-1",
	})
	if err != nil {
		t.Fatalf("Lookup() returned an unexpected error: %v", err)
	}
	if len(results) != 1 || results[0].SigningPublicKey != testPublicKey {
		t.Fatalf("expected the key matched on keyId, got %+v", results)
	}
}
