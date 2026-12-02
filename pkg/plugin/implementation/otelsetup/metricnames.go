package otelsetup

import (
	"strings"

	"go.opentelemetry.io/otel/sdk/metric"
)

// upstreamMetricPrefixes are the metric name prefixes MetricNamePrefix
// replaces.
var upstreamMetricPrefixes = []string{"onix_", "beckn_"}

// metricNameView exports each metric named with an upstream prefix as
// <prefix>_<rest of the name>. Other metrics keep their names.
func metricNameView(prefix string) metric.View {
	return func(i metric.Instrument) (metric.Stream, bool) {
		for _, p := range upstreamMetricPrefixes {
			if rest, ok := strings.CutPrefix(i.Name, p); ok {
				return metric.Stream{Name: prefix + "_" + rest, Description: i.Description, Unit: i.Unit}, true
			}
		}
		return metric.Stream{}, false
	}
}

// meterProviderOptions returns the options that rename metrics, or none when
// no prefix is set.
func meterProviderOptions(prefix string) []metric.Option {
	if prefix == "" {
		return nil
	}
	return []metric.Option{metric.WithView(metricNameView(prefix))}
}
