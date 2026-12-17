package handler

import "github.com/beckn-one/beckn-onix/pkg/plugin"

// serviceName is the service the /health body reports.
var serviceName = "beckn-adapter"

// defaultPayloadNamespace is the payload store's key namespace when its
// config sets none.
const defaultPayloadNamespace = "onix"

// SetServiceName sets the service the /health body reports. An empty name
// keeps the default.
func SetServiceName(name string) {
	if name != "" {
		serviceName = name
	}
}

// payloadNamespace returns the payload store's key namespace: the "namespace"
// key of its config, or the default when unset.
func payloadNamespace(cfg *plugin.Config) string {
	if cfg != nil && cfg.Config["namespace"] != "" {
		return cfg.Config["namespace"]
	}
	return defaultPayloadNamespace
}
