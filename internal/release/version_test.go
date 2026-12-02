package release

import (
	"testing"

	"github.com/cookiengineer/patchmap/pkg/model"
)

func TestSemverSchemeNormalizesCommonEcosystemVersions(t *testing.T) {
	scheme := SchemeFor(model.EcosystemCargo)
	if !scheme.Valid("1.2.3") || !scheme.Valid("v1.2.3") {
		t.Fatal("Cargo semver versions should be valid")
	}
	if scheme.Compare("1.2.3", "1.2.4") >= 0 {
		t.Fatal("Cargo version ordering failed")
	}
	if !scheme.Prerelease("1.2.3-rc.1") {
		t.Fatal("prerelease not detected")
	}
	if scheme.Major("1.2.3") != "1" || scheme.MajorMinor("1.2.3") != "1.2" {
		t.Fatal("major components failed")
	}
}

func TestNuGetSchemeHandlesFourPartVersions(t *testing.T) {
	scheme := SchemeFor(model.EcosystemNuGet)
	if !scheme.Valid("1.2.3.4") {
		t.Fatal("four-part NuGet version should be valid")
	}
	if scheme.Compare("1.2.3.4", "1.2.3.5") >= 0 {
		t.Fatal("NuGet version ordering failed")
	}
	if scheme.Compare("1.2.3", "1.2.3.0") != 0 {
		t.Fatal("missing NuGet parts should compare as zero")
	}
	if scheme.Compare("1.2.3-beta", "1.2.3") >= 0 {
		t.Fatal("NuGet prerelease should sort before release")
	}
}

func TestRubySchemeOrdersPrereleases(t *testing.T) {
	scheme := SchemeFor(model.EcosystemRubyGems)
	if scheme.Compare("1.0.0.rc1", "1.0.0") >= 0 {
		t.Fatal("Ruby prerelease should sort before release")
	}
	if scheme.Compare("1.0.0", "1.0.1") >= 0 {
		t.Fatal("Ruby version ordering failed")
	}
	if !scheme.Prerelease("1.0.0.rc1") {
		t.Fatal("Ruby prerelease not detected")
	}
}

func TestSelectWithCargoVersions(t *testing.T) {
	releases := []model.Release{
		{Module: "serde", Version: "1.2.3"},
		{Module: "serde", Version: "1.2.4"},
		{Module: "serde", Version: "1.3.0"},
		{Module: "serde", Version: "2.0.0"},
	}
	selected := SelectWith(SchemeFor(model.EcosystemCargo), "1.2.3", releases, nil, Options{})
	if len(selected) != 3 {
		t.Fatalf("unexpected candidates: %#v", selected)
	}
	if selected[0].Version != "1.2.4" || selected[1].Version != "1.3.0" || selected[2].Version != "2.0.0" {
		t.Fatalf("unexpected candidate order: %#v", selected)
	}
}

func TestDeltaBetweenWithNonGoVersions(t *testing.T) {
	delta := DeltaBetweenWith(SchemeFor(model.EcosystemCargo), "1.2.3", "1.3.0")
	if delta.Kind != model.DeltaMinor {
		t.Fatalf("unexpected delta: %#v", delta)
	}
}
