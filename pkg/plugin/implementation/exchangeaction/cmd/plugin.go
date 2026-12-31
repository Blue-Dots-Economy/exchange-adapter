// Command plugin builds the exchangeAction step as a loadable plugin. The .so is
// named exchangeAction, the id a receiver names in plugins.steps and steps.
package main

import (
	"context"
	"io"

	"github.com/beckn-one/beckn-onix/pkg/plugin/definition"
	"github.com/beckn-one/beckn-onix/pkg/plugin/implementation/exchangeaction"
)

type provider struct{}

func (provider) New(_ context.Context, config map[string]string) (definition.Step, func(), error) {
	cfg, err := exchangeaction.ConfigFrom(config)
	if err != nil {
		return nil, nil, err
	}
	closer := func() {
		if c, ok := cfg.Locker.(io.Closer); ok {
			_ = c.Close()
		}
	}
	return exchangeaction.New(cfg), closer, nil
}

// Provider is the symbol the plugin manager loads.
var Provider = provider{}
