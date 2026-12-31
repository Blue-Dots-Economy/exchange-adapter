package handler

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/exchangeenvelope"
)

// askedRequester records what the step passed on, so a test can assert the
// step read the body rather than that the registry refused.
type askedRequester struct {
	caller         string
	action         string
	schemaContexts []string
	refuse         error
	// confirm checks
	targetCaller string
	target       *model.ItemScope
	refuseTarget error
}

func (r *askedRequester) CheckCrossNetworkAction(_ context.Context, caller string, target model.ItemScope) error {
	r.targetCaller, r.target = caller, &target
	return r.refuseTarget
}

func (r *askedRequester) CheckCrossNetworkRequester(_ context.Context, caller, action string, schemaContexts []string) error {
	r.caller, r.action, r.schemaContexts = caller, action, schemaContexts
	return r.refuse
}

func (r *askedRequester) Lookup(context.Context, *model.Subscription) ([]model.Subscription, error) {
	return nil, nil
}

// keysOnlyRegistry resolves keys and knows nothing about admission.
type keysOnlyRegistry struct{}

func (keysOnlyRegistry) Lookup(context.Context, *model.Subscription) ([]model.Subscription, error) {
	return nil, nil
}

func requestFor(action, sender string, contexts ...string) *model.StepContext {
	body := `{"context":{"action":"` + action + `","senderId":"` + sender + `"`
	if len(contexts) > 0 {
		body += `,"schemaContext":["` + strings.Join(contexts, `","`) + `"]`
	}
	body += `}}`
	return &model.StepContext{Context: context.Background(), Body: []byte(body)}
}

func TestAStepIsRefusedARegistryThatCannotJudgeAdmission(t *testing.T) {
	t.Parallel()

	if _, err := newCrossNetworkRequesterStep(keysOnlyRegistry{}); err == nil {
		t.Fatal("a registry that cannot list admitted networks must be refused at startup")
	}
}

func TestTheCallerAndWhatTheyAskedForComeFromTheBody(t *testing.T) {
	t.Parallel()

	registry := &askedRequester{}
	step, err := newCrossNetworkRequesterStep(registry)
	if err != nil {
		t.Fatalf("building the step: %v", err)
	}

	if err := step.Run(requestFor("discover", "other.example", "https://x/Mandi/context.jsonld")); err != nil {
		t.Fatalf("a caller we agreed to answer must pass: %v", err)
	}
	if registry.caller != "other.example" {
		t.Errorf("caller: got %q, want the body's senderId", registry.caller)
	}
	if registry.action != "discover" {
		t.Errorf("action: got %q, want discover", registry.action)
	}
	if len(registry.schemaContexts) != 1 || registry.schemaContexts[0] != "https://x/Mandi/context.jsonld" {
		t.Errorf("schemaContexts: got %v, want the body's schemaContext", registry.schemaContexts)
	}
}

func TestARefusalFromTheRegistryStopsTheRequest(t *testing.T) {
	t.Parallel()

	refused := errors.New("other.example is not a network we agreed to give to")
	step, err := newCrossNetworkRequesterStep(&askedRequester{refuse: refused})
	if err != nil {
		t.Fatalf("building the step: %v", err)
	}

	err = step.Run(requestFor("discover", "other.example"))
	if err == nil {
		t.Fatal("a refused caller must not reach the rest of the pipeline")
	}
	if !strings.Contains(err.Error(), "not a network we agreed to give to") {
		t.Errorf("the registry's reason must survive: %v", err)
	}
}

func TestARequestNamingNoSenderIsRefused(t *testing.T) {
	t.Parallel()

	registry := &askedRequester{}
	step, err := newCrossNetworkRequesterStep(registry)
	if err != nil {
		t.Fatalf("building the step: %v", err)
	}

	if err := step.Run(requestFor("discover", "")); err == nil {
		t.Fatal("a request naming no sender names nobody to judge, so it must be refused")
	}
}

func TestABodyThatIsNotJSONIsRefused(t *testing.T) {
	t.Parallel()

	step, err := newCrossNetworkRequesterStep(&askedRequester{})
	if err != nil {
		t.Fatalf("building the step: %v", err)
	}

	err = step.Run(&model.StepContext{Context: context.Background(), Body: []byte("not json")})
	if err == nil {
		t.Fatal("a body that cannot be read names no caller, so it must be refused")
	}
}

func confirmFor(sender, sourceNetwork string, target string) *model.StepContext {
	body := `{"context":{"action":"confirm","senderId":"` + sender + `","transactionId":"t-1"},"message":{"action":{` +
		`"action_type":"apply",` +
		`"source_item":{"item_network":"` + sourceNetwork + `","item_domain":"jobs","item_type":"profile_1.0","item_id":"i-1","item_instance_url":"https://a"},` +
		`"target_item":` + target + `}}}`
	return &model.StepContext{Context: exchangeenvelope.MarkOpened(context.Background()), Body: []byte(body)}
}

const confirmTarget = `{"item_network":"blue_dot","item_domain":"jobs","item_type":"job_posting_2.0","item_id":"i-2","item_instance_url":"https://b"}`

func TestAConfirmIsJudgedByThePackItNamesAndItsSource(t *testing.T) {
	t.Parallel()

	registry := &askedRequester{}
	step, _ := newCrossNetworkRequesterStep(registry)
	if err := step.Run(confirmFor("other.example", "other.example", confirmTarget)); err != nil {
		t.Fatalf("an agreed requester's confirm must pass: %v", err)
	}
	if registry.action != "confirm" || registry.caller != "other.example" {
		t.Errorf("the registry was not asked about the confirm's caller: %+v", registry)
	}
	want := model.ItemScope{Network: "blue_dot", Domain: "jobs", ItemType: "job_posting_2.0"}
	if registry.target == nil || *registry.target != want || registry.targetCaller != "other.example" {
		t.Errorf("target asked about = %+v for %q, want %+v", registry.target, registry.targetCaller, want)
	}
}

func TestAConfirmWhoseSourceIsNotTheSenderIsRefused(t *testing.T) {
	t.Parallel()

	registry := &askedRequester{}
	step, _ := newCrossNetworkRequesterStep(registry)
	err := step.Run(confirmFor("other.example", "someone.else", confirmTarget))
	var coded *model.CodedErr
	if !errors.As(err, &coded) || coded.Code != "AUT_UNAUTHORIZED_ACTION" {
		t.Fatalf("a confirm from another exchange's records must be AUT_UNAUTHORIZED_ACTION, got %v", err)
	}
	if registry.target != nil {
		t.Error("the pack was judged for a confirm already refused")
	}
}

func TestAConfirmForAPackNotAgreedIsRefused(t *testing.T) {
	t.Parallel()

	registry := &askedRequester{refuseTarget: errors.New("acted on a schema pack we did not agree to give")}
	step, _ := newCrossNetworkRequesterStep(registry)
	if err := step.Run(confirmFor("other.example", "other.example", confirmTarget)); err == nil {
		t.Fatal("a pack outside the agreement must stop the confirm")
	}
}

func TestAConfirmFromACallerWithNoAgreementIsNotJudgedFurther(t *testing.T) {
	t.Parallel()

	registry := &askedRequester{refuse: errors.New("not a network we agreed to give to")}
	step, _ := newCrossNetworkRequesterStep(registry)
	if err := step.Run(confirmFor("other.example", "other.example", confirmTarget)); err == nil {
		t.Fatal("no agreement must refuse the confirm")
	}
	if registry.target != nil {
		t.Error("the pack was judged for a caller with no agreement")
	}
}

func TestAConfirmWithNoReadableActionIsRefused(t *testing.T) {
	t.Parallel()

	step, _ := newCrossNetworkRequesterStep(&askedRequester{})
	for name, body := range map[string]string{
		"no message":     `{"context":{"action":"confirm","senderId":"other.example"}}`,
		"no action":      `{"context":{"action":"confirm","senderId":"other.example"},"message":{}}`,
		"no target item": `{"context":{"action":"confirm","senderId":"other.example"},"message":{"action":{"action_type":"apply","source_item":{"item_network":"other.example"}}}}`,
	} {
		err := step.Run(&model.StepContext{Context: exchangeenvelope.MarkOpened(context.Background()), Body: []byte(body)})
		var coded *model.CodedErr
		if !errors.As(err, &coded) || coded.Code != "AUT_UNAUTHORIZED_ACTION" {
			t.Errorf("%s: got %v, want AUT_UNAUTHORIZED_ACTION", name, err)
		}
	}
}

func TestOtherActionsAreNotJudgedByPack(t *testing.T) {
	t.Parallel()

	registry := &askedRequester{}
	step, _ := newCrossNetworkRequesterStep(registry)
	for _, action := range []string{"cancel", "update"} {
		if err := step.Run(requestFor(action, "other.example")); err != nil {
			t.Fatalf("an agreed requester's %s must pass: %v", action, err)
		}
	}
	if registry.target != nil {
		t.Error("only a confirm is judged by its target pack")
	}
}

func TestAConfirmThatWasNotDecryptedIsRefused(t *testing.T) {
	t.Parallel()

	step, _ := newCrossNetworkRequesterStep(&askedRequester{})
	ctx := confirmFor("other.example", "other.example", confirmTarget)
	ctx.Context = context.Background()
	err := step.Run(ctx)
	var coded *model.CodedErr
	if !errors.As(err, &coded) || coded.Code != "ENCRYPTION_FAILED" {
		t.Fatalf("got %v, want ENCRYPTION_FAILED", err)
	}
}

// sourceRegistry also judges the source of an on_status.
type sourceRegistry struct {
	askedRequester
	sources []string
	refuse2 error
}

func (r *sourceRegistry) CheckCrossNetworkSource(_ context.Context, caller string) error {
	r.sources = append(r.sources, caller)
	return r.refuse2
}

func TestAnOnStatusIsJudgedAsFromASourceNotARequester(t *testing.T) {
	t.Parallel()

	registry := &sourceRegistry{}
	step, _ := newCrossNetworkRequesterStep(registry)
	if err := step.Run(requestFor("on_status", "other.example")); err != nil {
		t.Fatalf("an agreed source's on_status must pass: %v", err)
	}
	if len(registry.sources) != 1 || registry.sources[0] != "other.example" || registry.caller != "" {
		t.Errorf("asked sources %v, requester %q; want the source check only", registry.sources, registry.caller)
	}

	registry = &sourceRegistry{refuse2: errors.New("not a network we agreed to take from")}
	step, _ = newCrossNetworkRequesterStep(registry)
	if err := step.Run(requestFor("on_status", "other.example")); err == nil {
		t.Fatal("an on_status from a network we do not take from must be refused")
	}

	// A registry that cannot judge a source refuses, never passes.
	step, _ = newCrossNetworkRequesterStep(&askedRequester{})
	if err := step.Run(requestFor("on_status", "other.example")); err == nil {
		t.Fatal("an on_status passed a registry that cannot judge sources")
	}
}
