package cdx

import (
	"bytes"
	"testing"

	"github.com/cookiengineer/patchmap/pkg/model"
)

func TestGoPURL(t *testing.T) {
	got := GoPURL("github.com/foo/bar", "v1.2.3", "linux", "amd64")
	want := "pkg:golang/github.com/foo/bar@v1.2.3?goarch=amd64&goos=linux&type=module"
	if got != want {
		t.Fatalf("GoPURL() = %q, want %q", got, want)
	}
	if ref := GoBOMRef("github.com/foo/bar", "v1.2.3"); ref != "pkg:golang/github.com/foo/bar@v1.2.3?type=module" {
		t.Fatalf("GoBOMRef() = %q", ref)
	}
}

func TestParsePURL(t *testing.T) {
	kind, path, version, qualifiers, err := ParsePURL("pkg:golang/github.com/foo/bar@v2.0.0%2Bincompatible?type=module&goos=linux")
	if err != nil {
		t.Fatal(err)
	}
	if kind != "golang" || path != "github.com/foo/bar" || version != "v2.0.0+incompatible" {
		t.Fatalf("unexpected parse: %q %q %q", kind, path, version)
	}
	if qualifiers["type"] != "module" || qualifiers["goos"] != "linux" {
		t.Fatalf("unexpected qualifiers: %#v", qualifiers)
	}
	if EcosystemFromPURL("pkg:golang/github.com/foo/bar@v1.0.0") != model.EcosystemGo {
		t.Fatal("expected Go ecosystem")
	}
}

func TestModelBOMRoundTrip(t *testing.T) {
	sbom := &model.SBOM{
		Main: &model.Component{
			Ecosystem: model.EcosystemGo,
			Module:    "example.com/app",
			Version:   "v1.0.0",
			PURL:      GoPURL("example.com/app", "v1.0.0", "linux", "amd64"),
			BOMRef:    GoBOMRef("example.com/app", "v1.0.0"),
			Main:      true,
		},
		Components: []model.Component{{
			Ecosystem: model.EcosystemGo,
			Module:    "example.com/dep",
			Version:   "v1.2.0",
			PURL:      GoPURL("example.com/dep", "v1.2.0", "linux", "amd64"),
			BOMRef:    GoBOMRef("example.com/dep", "v1.2.0"),
			Scope:     model.ScopeRequired,
			Direct:    true,
			Hashes:    []model.Hash{{Algorithm: "SHA-256", Value: "abc"}},
		}},
		Edges: []model.Edge{{From: GoBOMRef("example.com/app", "v1.0.0"), To: GoBOMRef("example.com/dep", "v1.2.0")}},
	}

	var jsonBuffer bytes.Buffer
	if err := Encode(&jsonBuffer, sbom, FormatJSON); err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(&jsonBuffer, FormatJSON)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Main == nil || decoded.Main.Module != "example.com/app" {
		t.Fatalf("main component lost: %#v", decoded.Main)
	}
	if len(decoded.Components) != 1 || decoded.Components[0].Module != "example.com/dep" {
		t.Fatalf("components lost: %#v", decoded.Components)
	}
	if !decoded.Components[0].Direct {
		t.Fatal("expected dependency to be marked direct")
	}

	var xmlBuffer bytes.Buffer
	if err := Encode(&xmlBuffer, sbom, FormatXML); err != nil {
		t.Fatal(err)
	}
	if _, err := Decode(&xmlBuffer, FormatXML); err != nil {
		t.Fatal(err)
	}
}
