package release

import (
	"reflect"
	"testing"

	"github.com/cookiengineer/patchmap/pkg/model"
)

func releases(versions ...string) []model.Release {
	result := make([]model.Release, 0, len(versions))
	for _, version := range versions {
		result = append(result, model.Release{Module: "example.com/dep", Version: version})
	}
	return result
}

func versionsOf(releases []model.Release) []string {
	result := make([]string, 0, len(releases))
	for _, release := range releases {
		result = append(result, release.Version)
	}
	return result
}

func TestSelectTracks(t *testing.T) {
	all := releases("v1.0.0", "v1.2.0", "v1.2.1", "v1.3.0", "v2.0.0", "v2.1.0", "v3.0.0")
	selected := Select("v1.0.0", all, nil, Options{})
	want := []string{"v1.3.0", "v3.0.0"}
	if !reflect.DeepEqual(versionsOf(selected), want) {
		t.Fatalf("Select() = %v, want %v", versionsOf(selected), want)
	}
}

func TestSelectFixedAndSecurityOnly(t *testing.T) {
	all := releases("v1.0.0", "v1.0.1", "v1.0.2", "v1.1.0")
	selected := Select("v1.0.0", all, []string{"1.0.2"}, Options{SecurityOnly: true})
	if !reflect.DeepEqual(versionsOf(selected), []string{"v1.0.2"}) {
		t.Fatalf("Select security-only = %v", versionsOf(selected))
	}
	selected = Select("v1.0.0", all, []string{"1.0.2"}, Options{})
	if !reflect.DeepEqual(versionsOf(selected), []string{"v1.0.2", "v1.1.0"}) {
		t.Fatalf("Select with fix = %v", versionsOf(selected))
	}
}

func TestSelectIgnoresRetractedPrereleaseAndPseudo(t *testing.T) {
	all := []model.Release{
		{Module: "example.com/dep", Version: "v1.0.0"},
		{Module: "example.com/dep", Version: "v1.0.1", Retracted: true},
		{Module: "example.com/dep", Version: "v1.1.0-beta.1", Prerelease: true},
		{Module: "example.com/dep", Version: "v1.1.0-0.20200101000000-abcdefabcdef", Pseudo: true},
		{Module: "example.com/dep", Version: "v1.1.0"},
	}
	if selected := Select("v1.0.0", all, nil, Options{}); !reflect.DeepEqual(versionsOf(selected), []string{"v1.1.0"}) {
		t.Fatalf("unexpected selection: %v", versionsOf(selected))
	}
	prereleaseOnly := []model.Release{
		{Module: "example.com/dep", Version: "v1.0.0"},
		{Module: "example.com/dep", Version: "v1.1.0-beta.1", Prerelease: true},
	}
	if selected := Select("v1.0.0", prereleaseOnly, nil, Options{IncludePrerelease: true}); !contains(versionsOf(selected), "v1.1.0-beta.1") {
		t.Fatalf("prerelease not included: %v", versionsOf(selected))
	}
}

func TestDeltaBetween(t *testing.T) {
	cases := []struct {
		current, candidate string
		want               model.DeltaKind
	}{
		{"v1.2.3", "v1.2.4", model.DeltaPatch},
		{"v1.2.3", "v1.3.0", model.DeltaMinor},
		{"v1.2.3", "v2.0.0", model.DeltaMajor},
		{"v1.2.3", "v1.2.3-beta.1", model.DeltaPrerelease},
		{"v1.2.3", "v1.2.0", model.DeltaDowngrade},
	}
	for _, test := range cases {
		if got := DeltaBetween(test.current, test.candidate); got.Kind != test.want {
			t.Errorf("DeltaBetween(%s, %s) = %s, want %s", test.current, test.candidate, got.Kind, test.want)
		}
	}
}

func TestFirstFixed(t *testing.T) {
	all := releases("v1.0.0", "v1.0.1", "v1.0.2", "v1.1.0")
	candidate, ok := FirstFixed("v1.0.0", all, []string{"1.0.1", "1.0.2"})
	if !ok || candidate.Version != "v1.0.2" {
		t.Fatalf("FirstFixed() = %#v, %t", candidate, ok)
	}
	if _, ok := FirstFixed("v1.0.0", all, []string{"1.0.0"}); ok {
		t.Fatal("expected no candidate for already-fixed version")
	}
}

func contains(values []string, value string) bool {
	for _, current := range values {
		if current == value {
			return true
		}
	}
	return false
}
