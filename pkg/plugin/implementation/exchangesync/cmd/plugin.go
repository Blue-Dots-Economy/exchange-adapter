// Command plugin builds the exchangeSync step as a loadable plugin. The .so is
// named exchangeSync, the id a receiver names in plugins.steps and steps.
package main

import (
	"context"

	"github.com/beckn-one/beckn-onix/pkg/plugin/definition"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/exchangesync"
)

type provider struct{}

func (provider) New(_ context.Context, config map[string]string) (definition.Step, func(), error) {
	cfg, err := exchangesync.ConfigFrom(config)
	if err != nil {
		return nil, nil, err
	}
	return exchangesync.New(cfg), nil, nil
}

// Provider is the symbol the plugin manager loads.
var Provider = provider{}
