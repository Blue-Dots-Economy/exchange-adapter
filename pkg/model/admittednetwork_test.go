package model

import (
	"slices"
	"testing"
)

func TestADirectionIsAgreedWhenItIsPresent(t *testing.T) {
	t.Parallel()

	packs := &FederationDirection{SchemaPacks: []string{"https://x/MandiPrice/v0.1/attributes.yaml"}}

	for name, tc := range map[string]struct {
		network     AdmittedNetwork
		isSource    bool
		isRequester bool
	}{
		"source only":    {AdmittedNetwork{Agreement: Agreement{Source: packs}}, true, false},
		"requester only": {AdmittedNetwork{Agreement: Agreement{Requester: packs}}, false, true},
		"both":           {AdmittedNetwork{Agreement: Agreement{Source: packs, Requester: packs}}, true, true},
		"neither":        {AdmittedNetwork{}, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := tc.network.IsSource(); got != tc.isSource {
				t.Errorf("IsSource() = %v, want %v", got, tc.isSource)
			}
			if got := tc.network.IsRequester(); got != tc.isRequester {
				t.Errorf("IsRequester() = %v, want %v", got, tc.isRequester)
			}
		})
	}
}

func TestThePacksWeTakeComeFromTheSourceDirection(t *testing.T) {
	t.Parallel()

	network := AdmittedNetwork{Agreement: Agreement{
		Source:    &FederationDirection{SchemaPacks: []string{"mandi"}},
		Requester: &FederationDirection{SchemaPacks: []string{"weather"}},
	}}

	if got := network.SourcePacks(); len(got) != 1 || got[0] != "mandi" {
		t.Errorf("SourcePacks() = %v, want what we take, not what we give", got)
	}
	if got := network.RequesterPacks(); len(got) != 1 || got[0] != "weather" {
		t.Errorf("RequesterPacks() = %v, want what we give", got)
	}
}

func TestAnUnagreedDirectionHasNoPacks(t *testing.T) {
	t.Parallel()

	network := AdmittedNetwork{Agreement: Agreement{Source: &FederationDirection{SchemaPacks: []string{"mandi"}}}}

	if got := network.RequesterPacks(); got != nil {
		t.Errorf("RequesterPacks() = %v, want none -- they may not read from us at all", got)
	}
}

func TestAnAgreementReadsAsTheContextsADiscoverNames(t *testing.T) {
	t.Parallel()

	a := Agreement{
		Source:    &FederationDirection{SchemaPacks: []string{"https://x/MandiPrice/v0.1/attributes.yaml"}},
		Requester: &FederationDirection{SchemaPacks: []string{"https://x/Weather/v0.1/attributes.yaml", "  "}},
	}

	if got := a.SourceContexts(); len(got) != 1 || got[0] != "https://x/MandiPrice/v0.1/context.jsonld" {
		t.Errorf("SourceContexts() = %v, want the context document beside the pack", got)
	}
	if got := a.RequesterContexts(); len(got) != 1 || got[0] != "https://x/Weather/v0.1/context.jsonld" {
		t.Errorf("RequesterContexts() = %v, want the blank entry dropped", got)
	}
}

func TestAnUnagreedDirectionNamesNoContexts(t *testing.T) {
	t.Parallel()

	if got := (Agreement{}).RequesterContexts(); len(got) != 0 {
		t.Errorf("RequesterContexts() = %v, want none", got)
	}
}

func TestOnlyAnAdmittedNetworkHasAnAgreement(t *testing.T) {
	t.Parallel()

	packs := &FederationDirection{SchemaPacks: []string{"mandi"}}

	for name, tc := range map[string]struct {
		agreement  Agreement
		agreed     bool
		directions []string
	}{
		"source only":    {Agreement{Source: packs}, true, []string{"source"}},
		"requester only": {Agreement{Requester: packs}, true, []string{"requester"}},
		"both":           {Agreement{Source: packs, Requester: packs}, true, []string{"source", "requester"}},
		"a provider":     {Agreement{}, false, nil},
	} {
		t.Run(name, func(t *testing.T) {
			if got := tc.agreement.Agreed(); got != tc.agreed {
				t.Errorf("Agreed() = %v, want %v", got, tc.agreed)
			}
			if got := tc.agreement.Directions(); !slices.Equal(got, tc.directions) {
				t.Errorf("Directions() = %v, want %v", got, tc.directions)
			}
		})
	}
}

func TestAPackAlreadyNamingItsContextIsLeftAlone(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct{ pack, want string }{
		"attributes": {
			"https://x/MandiPrice/v0.1/attributes.yaml",
			"https://x/MandiPrice/v0.1/context.jsonld",
		},
		"already the context": {
			"https://x/MandiPrice/v0.1/context.jsonld",
			"https://x/MandiPrice/v0.1/context.jsonld",
		},
		"trailing slash": {
			"https://x/MandiPrice/v0.1/",
			"https://x/MandiPrice/v0.1/context.jsonld",
		},
		"no filename": {
			"https://x/MandiPrice/v0.1",
			"https://x/MandiPrice/v0.1/context.jsonld",
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := Agreement{Source: &FederationDirection{SchemaPacks: []string{tc.pack}}}
			got := a.SourceContexts()
			if len(got) != 1 || got[0] != tc.want {
				t.Errorf("SourceContexts(%q) = %v, want [%s]", tc.pack, got, tc.want)
			}
		})
	}
}

func TestNarrowingToOnePackLeavesTheNetworkAsItWas(t *testing.T) {
	t.Parallel()

	jobs := "https://b/schemas/job_posting_1.0/attributes.yaml"
	profiles := "https://b/schemas/profile_1.0/attributes.yaml"
	network := AdmittedNetwork{ID: "b", Agreement: Agreement{
		Source:    &FederationDirection{SchemaPacks: []string{jobs, profiles}},
		Requester: &FederationDirection{SchemaPacks: []string{jobs}},
	}}

	one := network.ForSourcePack(profiles)

	if got := one.SourcePacks(); !slices.Equal(got, []string{profiles}) {
		t.Errorf("narrowed SourcePacks() = %v, want [%s]", got, profiles)
	}
	if got := one.RequesterPacks(); !slices.Equal(got, []string{jobs}) {
		t.Errorf("narrowed RequesterPacks() = %v, want [%s]", got, jobs)
	}
	if got := network.SourcePacks(); !slices.Equal(got, []string{jobs, profiles}) {
		t.Errorf("original SourcePacks() = %v, want both packs", got)
	}
}

func TestNarrowingToOnePackKeepsOnlyItsMapping(t *testing.T) {
	t.Parallel()

	jobs, profiles := "https://b/jobs/attributes.yaml", "https://b/profiles/attributes.yaml"
	network := AdmittedNetwork{Agreement: Agreement{Source: &FederationDirection{
		SchemaPacks: []string{jobs, profiles},
		SchemaMappings: []SchemaMapping{
			{SchemaPack: jobs, MapTo: "https://a/jobs/attributes.yaml"},
			{SchemaPack: profiles, MapTo: "https://a/profiles/attributes.yaml", Mapping: "https://a/m.yaml"},
		},
	}}}

	one := network.ForSourcePack(profiles)
	if m, ok := one.MappingFor(profiles); !ok || m.Mapping != "https://a/m.yaml" {
		t.Errorf("MappingFor(profiles) = %+v, %v; want its entry", m, ok)
	}
	if _, ok := one.MappingFor(jobs); ok {
		t.Error("the narrowed network still holds the other pack's mapping")
	}
	if _, ok := (AdmittedNetwork{}).MappingFor(jobs); ok {
		t.Error("a network we take nothing from has a mapping")
	}
}
