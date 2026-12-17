package otelsetup

import (
	"context"
	"sort"
	"testing"

	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func exportedNames(t *testing.T, prefix string) []string {
	t.Helper()
	reader := metric.NewManualReader()
	opts := append([]metric.Option{metric.WithReader(reader)}, meterProviderOptions(prefix)...)
	meter := metric.NewMeterProvider(opts...).Meter("test")
	for _, n := range []string{"onix_step_errors_total", "beckn_signature_validations_total", "http_server_duration"} {
		c, err := meter.Int64Counter(n)
		if err != nil {
			t.Fatalf("counter %s: %v", n, err)
		}
		c.Add(context.Background(), 1)
	}
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("collect: %v", err)
	}
	var names []string
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			names = append(names, m.Name)
		}
	}
	sort.Strings(names)
	return names
}

func TestMetricNamePrefix(t *testing.T) {
	tests := []struct {
		prefix string
		want   []string
	}{
		{"", []string{"beckn_signature_validations_total", "http_server_duration", "onix_step_errors_total"}},
		{"exchange", []string{"exchange_signature_validations_total", "exchange_step_errors_total", "http_server_duration"}},
	}
	for _, tt := range tests {
		t.Run("prefix="+tt.prefix, func(t *testing.T) {
			got := exportedNames(t, tt.prefix)
			if len(got) != len(tt.want) {
				t.Fatalf("names = %v, want %v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Fatalf("names = %v, want %v", got, tt.want)
				}
			}
		})
	}
}
