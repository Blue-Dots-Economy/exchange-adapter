package sunbirdRegistry

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/beckn-one/beckn-onix/pkg/model"
)

const testAgreedPack = "https://x/MandiPrice/v0.1/attributes.yaml"
const testAgreedContext = "https://x/MandiPrice/v0.1/context.jsonld"

// admittedRecord is a network we admitted, in the given directions. A pack list
// is required on a real record, so each direction carries one.
func admittedRecord(agreed federationRole) participant {
	record := activeRecord()
	record.Role = roleList{roleNetwork}
	record.FederationRole = agreed
	return record
}

func agreedPacks() *federationDirection {
	return &federationDirection{SchemaPacks: []string{testAgreedPack}}
}

// admittingClient answers every search with one network admitted in the given
// directions.
func admittingClient(t *testing.T, role federationRole) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, recordJSON(t, admittedRecord(role)))
	}))
	t.Cleanup(srv.Close)
	return newTestClient(t, srv.URL, nil)
}

// discoverFor asks as a discover naming the given capabilities.
func discoverFor(t *testing.T, c *Client, contexts ...string) error {
	t.Helper()
	return c.CheckCrossNetworkRequester(context.Background(), testParticipantID, discoverAction, contexts)
}

func TestACallerWeAgreedToGiveToIsAllowed(t *testing.T) {
	t.Parallel()

	client := admittingClient(t, federationRole{Requester: agreedPacks()})
	if err := discoverFor(t, client, testAgreedContext); err != nil {
		t.Fatalf("a requester asking within the agreement must be allowed: %v", err)
	}
}

func TestACallerWeOnlyAgreedToReadFromIsRefused(t *testing.T) {
	t.Parallel()

	client := admittingClient(t, federationRole{Source: agreedPacks()})
	err := discoverFor(t, client, testAgreedContext)
	if err == nil {
		t.Fatal("a network we only read from must not be able to read from us")
	}
	if !strings.Contains(err.Error(), "not a network we agreed to give to") {
		t.Errorf("the refusal must name the direction: %v", err)
	}
}

// answeringWith is a registry answering every search with the given records.
func answeringWith(t *testing.T, records ...participant) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, recordJSON(t, records...))
	}))
	t.Cleanup(srv.Close)
	return newTestClient(t, srv.URL, nil)
}

func TestADiscoverFromARecordWithNoAgreementIsRefused(t *testing.T) {
	t.Parallel()

	// An ordinary participant carries no federationRole: it may not read our
	// records, whatever it names.
	err := discoverFor(t, answeringWith(t, activeRecord()), testAgreedContext)
	var coded *model.CodedErr
	if !errors.As(err, &coded) || coded.HTTPStatus() != http.StatusBadRequest {
		t.Fatalf("a discover with no agreement must be refused as a 400, got %v", err)
	}
}

func TestADiscoverFromACallerWeNeverAdmittedIsRefused(t *testing.T) {
	t.Parallel()

	// The registry answered, and the answer is that we hold no record for them.
	if err := discoverFor(t, answeringWith(t), testAgreedContext); err == nil {
		t.Fatal("a discover from a caller we hold no record for must be refused")
	}
}

func TestOtherActionsWithNoAgreementAreRefused(t *testing.T) {
	t.Parallel()

	// An action asks us to do something for the caller (R21-13): a caller we
	// never agreed to serve gets none, whatever the action.
	for name, client := range map[string]*Client{
		"no agreement": answeringWith(t, activeRecord()),
		"no record":    answeringWith(t),
	} {
		for _, action := range []string{"select", "confirm"} {
			err := client.CheckCrossNetworkRequester(context.Background(), testParticipantID, action, nil)
			var coded *model.CodedErr
			if !errors.As(err, &coded) || coded.Code != codeUnauthorizedAction {
				t.Errorf("%s, %s: want %s, got %v", name, action, codeUnauthorizedAction, err)
			}
		}
	}
}

func TestAnActionUnderASuspendedAgreementIsRefused(t *testing.T) {
	t.Parallel()

	record := admittedRecord(federationRole{Requester: agreedPacks()})
	record.Status = "suspended"
	client := answeringWith(t, record)
	if err := client.CheckCrossNetworkRequester(context.Background(), testParticipantID, "confirm", nil); err == nil {
		t.Fatal("an agreement that is not active must not allow an action")
	}
	scope, _ := model.ItemScopeOfPack(testActionPack)
	if err := client.CheckCrossNetworkAction(context.Background(), testParticipantID, scope); err == nil {
		t.Fatal("an agreement that is not active must not allow an action on its pack")
	}
}

// testActionPack is a Blue Dots pack URL, the kind an action names.
const testActionPack = "https://exchange-b.local/schemas/blue_dot/jobs/job_posting_2.0/attributes.yaml"

func actionClient(t *testing.T, role federationRole) *Client {
	t.Helper()
	return answeringWith(t, admittedRecord(role))
}

func TestAnActionOnAnAgreedPackIsAllowedForARequester(t *testing.T) {
	t.Parallel()

	client := actionClient(t, federationRole{Requester: &federationDirection{SchemaPacks: []string{
		"https://exchange-b.local/schemas/blue_dot/jobs/profile_1.0/attributes.yaml", testActionPack,
	}}})
	target := model.ItemScope{Network: "blue_dot", Domain: "jobs", ItemType: "job_posting_2.0"}
	if err := client.CheckCrossNetworkAction(context.Background(), testParticipantID, target); err != nil {
		t.Fatalf("an agreed requester acting on an agreed pack must pass: %v", err)
	}
}

func TestAnActionIsRefusedWhenTheAgreementDoesNotCoverTheTarget(t *testing.T) {
	t.Parallel()

	requester := federationRole{Requester: &federationDirection{SchemaPacks: []string{testActionPack}}}
	sourceOnly := federationRole{Source: &federationDirection{SchemaPacks: []string{testActionPack}}}
	target := model.ItemScope{Network: "blue_dot", Domain: "jobs", ItemType: "job_posting_2.0"}

	for name, c := range map[string]struct {
		client *Client
		target model.ItemScope
	}{
		"source-only agreement": {actionClient(t, sourceOnly), target},
		"no agreement":          {answeringWith(t, activeRecord()), target},
		"no record":             {answeringWith(t), target},
		"unagreed pack":         {actionClient(t, requester), model.ItemScope{Network: "blue_dot", Domain: "jobs", ItemType: "job_posting_1.0"}},
		"other domain":          {actionClient(t, requester), model.ItemScope{Network: "blue_dot", Domain: "services", ItemType: "job_posting_2.0"}},
		"other network":         {actionClient(t, requester), model.ItemScope{Network: "other", Domain: "jobs", ItemType: "job_posting_2.0"}},
	} {
		err := c.client.CheckCrossNetworkAction(context.Background(), testParticipantID, c.target)
		var coded *model.CodedErr
		if !errors.As(err, &coded) || coded.Code != codeUnauthorizedAction || coded.HTTPStatus() != http.StatusBadRequest {
			t.Errorf("%s: want a 400 %s, got %v", name, codeUnauthorizedAction, err)
		}
		if err != nil && strings.Contains(err.Error(), "job_posting") {
			t.Errorf("%s: the refusal names a pack: %v", name, err)
		}
	}
}

func TestAnActionNamingNoCallerIsRefused(t *testing.T) {
	t.Parallel()

	client := actionClient(t, federationRole{Requester: agreedPacks()})
	if err := client.CheckCrossNetworkAction(context.Background(), "", model.ItemScope{}); err == nil {
		t.Fatal("an action naming no caller must be refused")
	}
}

func TestADiscoverNamingNoSchemaContextIsRefused(t *testing.T) {
	t.Parallel()

	client := admittingClient(t, federationRole{Requester: agreedPacks()})
	err := discoverFor(t, client)
	if err == nil {
		t.Fatal("naming no schema context asks for everything, which no agreement covers")
	}
	if !strings.Contains(err.Error(), "named no schema context") {
		t.Errorf("the refusal must say what was missing: %v", err)
	}
}

func TestADiscoverAskingOutsideTheAgreementIsRefused(t *testing.T) {
	t.Parallel()

	client := admittingClient(t, federationRole{Requester: agreedPacks()})
	err := discoverFor(t, client, "https://x/WeatherObservation/v0.1/context.jsonld")
	if err == nil {
		t.Fatal("a capability outside the agreement must be refused")
	}
	if !strings.Contains(err.Error(), "did not agree to give") {
		t.Errorf("the refusal must not name what we hold: %v", err)
	}
}

func TestOnlyADiscoverIsCheckedAgainstTheAgreedCapabilities(t *testing.T) {
	t.Parallel()

	// A select carries no schemaContext, so the direction is the whole check.
	client := admittingClient(t, federationRole{Requester: agreedPacks()})
	if err := client.CheckCrossNetworkRequester(context.Background(), testParticipantID, "select", nil); err != nil {
		t.Fatalf("a select names no capability, so it must pass on direction alone: %v", err)
	}
}

func TestASelectFromANetworkWeOnlyReadFromIsStillRefused(t *testing.T) {
	t.Parallel()

	client := admittingClient(t, federationRole{Source: agreedPacks()})
	if err := client.CheckCrossNetworkRequester(context.Background(), testParticipantID, "select", nil); err == nil {
		t.Fatal("the direction is checked for every action, not only discover")
	}
}

func TestACallerNamingNobodyIsLeftAlone(t *testing.T) {
	t.Parallel()

	client := admittingClient(t, federationRole{Requester: agreedPacks()})
	if err := client.CheckCrossNetworkRequester(context.Background(), "", discoverAction, nil); err != nil {
		t.Fatalf("an empty caller is refused by the step, not judged here: %v", err)
	}
}

func TestARegistryThatCannotBeAskedRefuses(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)

	err := discoverFor(t, newTestClient(t, srv.URL, nil), testAgreedContext)
	if err == nil {
		t.Fatal("a registry we could not ask must refuse rather than allow")
	}
}

func TestARefusalIsTheCallersFaultNotOurs(t *testing.T) {
	t.Parallel()

	client := admittingClient(t, federationRole{Source: agreedPacks()})

	var coded *model.CodedErr
	if err := discoverFor(t, client, testAgreedContext); !errors.As(err, &coded) {
		t.Fatalf("a refusal must carry a status, got %T: %v", err, err)
	}
	if coded.HTTPStatus() != http.StatusBadRequest {
		t.Errorf("status: got %d, want 400", coded.HTTPStatus())
	}
}

// A half-filled admission record is still an admission.
func TestARecordMissingTheNetworkRoleIsStillJudged(t *testing.T) {
	t.Parallel()

	record := admittedRecord(federationRole{Source: agreedPacks()})
	record.Role = roleList{"provider"}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, recordJSON(t, record))
	}))
	t.Cleanup(srv.Close)

	err := discoverFor(t, newTestClient(t, srv.URL, nil), testAgreedContext)
	if err == nil {
		t.Fatal("a network we only read from must be refused whatever else its record says")
	}
	if !strings.Contains(err.Error(), "not a network we agreed to give to") {
		t.Errorf("the refusal must name the direction: %v", err)
	}
}

func TestARecordWithNoDiscoverAddressIsStillJudged(t *testing.T) {
	t.Parallel()

	record := admittedRecord(federationRole{Source: agreedPacks()})
	record.BaseURL = ""

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, recordJSON(t, record))
	}))
	t.Cleanup(srv.Close)

	if err := discoverFor(t, newTestClient(t, srv.URL, nil), testAgreedContext); err == nil {
		t.Fatal("an address we cannot call them at does not make them one we may answer")
	}
}
