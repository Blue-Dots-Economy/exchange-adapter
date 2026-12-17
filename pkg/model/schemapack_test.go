package model

import "testing"

func TestABlueDotsPackReadsAsItsScope(t *testing.T) {
	t.Parallel()

	for pack, want := range map[string]ItemScope{
		"https://b/schemas/blue_dot/provider/job_posting_1.0/attributes.yaml": {"blue_dot", "provider", "job_posting_1.0"},
		"https://b/x/schemas/blue_dot/seeker/profile_1.0/context.jsonld":      {"blue_dot", "seeker", "profile_1.0"},
	} {
		if got, ok := ItemScopeOfPack(pack); !ok || got != want {
			t.Errorf("ItemScopeOfPack(%q) = %v, %v; want %v", pack, got, ok, want)
		}
	}
	for _, pack := range []string{
		"https://openagrinet.github.io/network-specs/schema/WeatherObservation/v0.1/attributes.yaml",
		"https://b/schemas/blue_dot/provider",
		"://not a url",
	} {
		if got, ok := ItemScopeOfPack(pack); ok {
			t.Errorf("ItemScopeOfPack(%q) = %v, want no scope", pack, got)
		}
	}
}
