package sunbirdRegistry

import (
	"context"
	"testing"

	"github.com/beckn-one/beckn-onix/pkg/model"
)

func encryptionRecord(status string) participant {
	record := admittedRecord(federationRole{Source: agreedPacks()})
	record.Keys = append(record.Keys, key{
		OSID: "1-encr", Use: useEncr, Algorithm: "x25519", Value: keyEncodingPrefix + "published-encryption-key", Status: status,
	})
	return record
}

func TestEncryptionKeyIsTheActiveEncrKey(t *testing.T) {
	t.Parallel()

	got, err := answeringWith(t, encryptionRecord("active")).EncryptionKey(context.Background(), testParticipantID)
	if err != nil {
		t.Fatal(err)
	}
	if got != "published-encryption-key" {
		t.Errorf("EncryptionKey = %q, want the label stripped key", got)
	}
}

func TestEncryptionKeyIsFoundByAlgWhenTheRegistryHasNoUse(t *testing.T) {
	t.Parallel()

	record := admittedRecord(federationRole{Source: agreedPacks()})
	record.Keys = append(record.Keys, key{
		OSID: "1-enc", Algorithm: "x25519", Value: "alg-only-key", Status: "active",
	})
	got, err := answeringWith(t, record).EncryptionKey(context.Background(), testParticipantID)
	if err != nil {
		t.Fatal(err)
	}
	if got != "alg-only-key" {
		t.Errorf("EncryptionKey = %q, want the x25519 key", got)
	}
	if (key{Algorithm: "x25519"}).isSigning() {
		t.Error("an x25519 key must never verify a signature")
	}
}

func TestEncryptionKeyIsEmptyWhenNonePublishedOrRetiredOrInactive(t *testing.T) {
	t.Parallel()

	inactive := encryptionRecord("active")
	inactive.Status = "inactive"
	for name, record := range map[string]participant{
		"none published": admittedRecord(federationRole{Source: agreedPacks()}),
		"retired key":    encryptionRecord("inactive"),
		"inactive peer":  inactive,
	} {
		got, err := answeringWith(t, record).EncryptionKey(context.Background(), testParticipantID)
		if err != nil || got != "" {
			t.Errorf("%s: EncryptionKey = %q, %v; want empty", name, got, err)
		}
	}
}

func TestEncryptionKeyOfNobodyIsEmpty(t *testing.T) {
	t.Parallel()

	got, err := answeringWith(t).EncryptionKey(context.Background(), testParticipantID)
	if err != nil || got != "" {
		t.Errorf("EncryptionKey = %q, %v; want empty", got, err)
	}
	if got, err := answeringWith(t).EncryptionKey(context.Background(), " "); err != nil || got != "" {
		t.Errorf("blank id: %q, %v", got, err)
	}
}

func TestSourceCheckAllowsOnlyAnActiveSource(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	if err := admittingClient(t, federationRole{Source: agreedPacks()}).CheckCrossNetworkSource(ctx, testParticipantID); err != nil {
		t.Errorf("a source we agreed to take from was refused: %v", err)
	}
	if err := admittingClient(t, federationRole{Requester: agreedPacks()}).CheckCrossNetworkSource(ctx, testParticipantID); err == nil {
		t.Error("a network we only give to was taken as a source")
	}
	suspended := admittedRecord(federationRole{Source: agreedPacks()})
	suspended.Status = "inactive"
	if err := answeringWith(t, suspended).CheckCrossNetworkSource(ctx, testParticipantID); err == nil {
		t.Error("a suspended source was allowed")
	}
	if err := answeringWith(t).CheckCrossNetworkSource(ctx, testParticipantID); err == nil {
		t.Error("an unknown caller was allowed")
	}
	if err := admittingClient(t, federationRole{Source: agreedPacks()}).CheckCrossNetworkSource(ctx, ""); err == nil {
		t.Error("no caller was allowed")
	}
}

// TestLookupCarriesThePublishedEncryptionKey: a record with the X25519 key
// published next to the signing key (C121) resolves, by the signing key's id,
// with EncrPublicKey set (R25-11).
func TestLookupCarriesThePublishedEncryptionKey(t *testing.T) {
	t.Parallel()

	results, err := answeringWith(t, encryptionRecord("active")).Lookup(context.Background(), &model.Subscription{
		Subscriber: model.Subscriber{SubscriberID: testParticipantID},
		KeyID:      testOSID,
	})
	if err != nil || len(results) != 1 {
		t.Fatalf("Lookup() = %+v, %v", results, err)
	}
	if results[0].EncrPublicKey != "published-encryption-key" {
		t.Errorf("EncrPublicKey = %q", results[0].EncrPublicKey)
	}
	if results[0].SigningPublicKey != testPublicKey {
		t.Errorf("SigningPublicKey = %q; the encryption key must not replace it", results[0].SigningPublicKey)
	}
}
