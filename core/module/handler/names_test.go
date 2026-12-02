package handler

import (
	"testing"

	"github.com/beckn-one/beckn-onix/pkg/plugin"
)

func TestSetServiceName(t *testing.T) {
	t.Cleanup(func() { serviceName = "beckn-adapter" })

	SetServiceName("")
	if serviceName != "beckn-adapter" {
		t.Errorf("empty name changed the service to %q", serviceName)
	}
	SetServiceName("my-adapter")
	if serviceName != "my-adapter" {
		t.Errorf("service = %q, want my-adapter", serviceName)
	}
}

func TestPayloadNamespace(t *testing.T) {
	tests := []struct {
		name string
		cfg  *plugin.Config
		want string
	}{
		{"no config", nil, "onix"},
		{"no namespace key", &plugin.Config{Config: map[string]string{}}, "onix"},
		{"namespace set", &plugin.Config{Config: map[string]string{"namespace": "exchange"}}, "exchange"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := payloadNamespace(tt.cfg); got != tt.want {
				t.Errorf("payloadNamespace() = %q, want %q", got, tt.want)
			}
		})
	}
}
