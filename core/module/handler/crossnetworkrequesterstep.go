package handler

import (
	"context"
	"errors"
	"fmt"

	"github.com/beckn-one/beckn-onix/pkg/exchange/actionmsg"
	"github.com/beckn-one/beckn-onix/pkg/model"
	"github.com/beckn-one/beckn-onix/pkg/plugin/definition"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/exchangeenvelope"
)

// crossNetworkRequester is the half of the registry this step needs. Narrowed
// so a plugin that only distributes keys fails at startup, not per request.
type crossNetworkRequester interface {
	CheckCrossNetworkRequester(ctx context.Context, caller, action string, schemaContexts []string) error
	// CheckCrossNetworkAction judges the record a confirm acts on: the caller
	// must be a requester under an active agreement that covers its pack.
	CheckCrossNetworkAction(ctx context.Context, caller string, target model.ItemScope) error
}

// crossNetworkSource is the registry's judgement of the sender of an on_status:
// the exchange a copy we hold came from, under an active agreement.
type crossNetworkSource interface {
	CheckCrossNetworkSource(ctx context.Context, caller string) error
}

// codeUnauthorizedAction is the Beckn code for a caller who may not do this.
const codeUnauthorizedAction = "AUT_UNAUTHORIZED_ACTION"

// crossNetworkRequesterStep refuses a caller we did not agree to answer. List
// it after validateSign: alone, it judges a senderId nobody proved.
// See docs/adr/0004-sending-a-request-to-another-network.md
type crossNetworkRequesterStep struct {
	registry crossNetworkRequester
}

func newCrossNetworkRequesterStep(registry definition.RegistryLookup) (definition.Step, error) {
	admission, ok := registry.(crossNetworkRequester)
	if !ok {
		return nil, fmt.Errorf("invalid config: the Registry plugin cannot judge admission, " +
			"so checkCrossNetworkRequester would pass every caller")
	}
	return &crossNetworkRequesterStep{registry: admission}, nil
}

func (s *crossNetworkRequesterStep) Run(ctx *model.StepContext) error {
	_, becknContext, becknErr := model.ExtractContext(ctx.Body)
	if becknErr != nil {
		return model.WrapExtractContextErr("could not read the request context", becknErr)
	}

	// Refused, not skipped: naming nobody must never read as "allow".
	caller := model.ResolveCallerID(becknContext, model.RoleBPP)
	if caller == "" {
		return model.NewBadReqErr("", fmt.Errorf(
			"the request names no sender, so there is nobody to judge: set context.senderId"))
	}

	action, _ := becknContext["action"].(string)
	if action == actionmsg.ActionOnStatus {
		// B tells A the status of a request A sent: the sender is a source of
		// ours, not a requester. Refused when the registry cannot say.
		source, ok := s.registry.(crossNetworkSource)
		if !ok {
			return model.NewBadReqErr(codeUnauthorizedAction, fmt.Errorf("this registry cannot judge a source, so %s is refused", action))
		}
		return source.CheckCrossNetworkSource(ctx, caller)
	}
	if err := s.registry.CheckCrossNetworkRequester(ctx, caller, action, schemaContextOf(becknContext)); err != nil {
		return err
	}
	if action == actionmsg.ActionConfirm {
		return s.checkConfirm(ctx, caller)
	}
	return nil
}

// checkConfirm judges what a confirm asks for, once the caller's agreement is
// known to allow actions at all (R21-13, R21-4): the record acted on must be of
// a pack the agreement covers, and the action must come from the caller's own
// records, so one exchange cannot act in another's name. Anything unreadable
// is refused: a confirm that shows no pack and no source shows no authority.
func (s *crossNetworkRequesterStep) checkConfirm(ctx *model.StepContext, caller string) error {
	if !exchangeenvelope.Opened(ctx) {
		// The step reads message.action as plain text, which only openAction
		// produces from a ciphertext (R25-13: no plain-text fallback).
		return model.NewBadReqErr(exchangeenvelope.CodeEncryptionFailed, errors.New(
			"the confirm's action was not decrypted: list openAction before checkCrossNetworkRequester"))
	}
	_, request, err := actionmsg.DecodeConfirm(ctx.Body)
	if err != nil {
		return model.NewBadReqErr(codeUnauthorizedAction, fmt.Errorf("the confirm shows no action to authorize: %w", err))
	}
	source, _ := request.SourceItem()
	if source.Network != caller {
		return model.NewBadReqErr(codeUnauthorizedAction, fmt.Errorf(
			"the confirm's source record is not %s's: an exchange acts only from its own records", caller))
	}
	target, _ := request.TargetItem()
	return s.registry.CheckCrossNetworkAction(ctx, caller, model.ItemScope{
		Network: target.Network, Domain: target.Domain, ItemType: target.Type,
	})
}

// schemaContextOf reads the schema contexts a discover names.
func schemaContextOf(becknContext map[string]any) []string {
	listed, _ := becknContext["schemaContext"].([]any)
	schemaContexts := make([]string, 0, len(listed))
	for _, entry := range listed {
		if name, ok := entry.(string); ok && name != "" {
			schemaContexts = append(schemaContexts, name)
		}
	}
	return schemaContexts
}
