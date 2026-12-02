package cdx

import (
	"bytes"
	"testing"

	cyclonedx "github.com/CycloneDX/cyclonedx-go"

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

func TestPURLForEcosystems(t *testing.T) {
	tests := []struct {
		ecosystem model.Ecosystem
		module    string
		version   string
		want      string
	}{
		{model.EcosystemCargo, "serde", "1.0.0", "pkg:cargo/serde@1.0.0"},
		{model.EcosystemNuGet, "Newtonsoft.Json", "13.0.3", "pkg:nuget/Newtonsoft.Json@13.0.3"},
		{model.EcosystemComposer, "monolog/monolog", "3.6.0", "pkg:composer/monolog/monolog@3.6.0"},
		{model.EcosystemRubyGems, "rails", "7.1.0", "pkg:gem/rails@7.1.0"},
		{model.EcosystemNPM, "@angular/animation", "12.3.1", "pkg:npm/%40angular/animation@12.3.1"},
		{model.EcosystemJava, "org.apache.commons:commons-lang3", "3.12.0", "pkg:maven/org.apache.commons/commons-lang3@3.12.0"},
	}
	for _, test := range tests {
		got := PURL(test.ecosystem, test.module, test.version)
		if got != test.want {
			t.Errorf("PURL(%s, %s, %s) = %q, want %q", test.ecosystem, test.module, test.version, got, test.want)
		}
		if detected := EcosystemFromPURL(got); detected != test.ecosystem {
			t.Errorf("EcosystemFromPURL(%q) = %q, want %q", got, detected, test.ecosystem)
		}
	}
}

func TestComponentFromModelBuildsPURLs(t *testing.T) {
	component := componentFromModel(model.Component{
		Ecosystem: model.EcosystemCargo,
		Module:    "serde",
		Version:   "1.0.0",
	})
	if component.PackageURL != "pkg:cargo/serde@1.0.0" {
		t.Fatalf("package URL not built: %#v", component)
	}
	if component.BOMRef != "pkg:cargo/serde@1.0.0" {
		t.Fatalf("BOM ref not built: %#v", component)
	}
}

func TestToModelEcosystemPURLs(t *testing.T) {
	bom := cyclonedx.NewBOM()
	components := []cyclonedx.Component{
		{
			Type:       cyclonedx.ComponentTypeLibrary,
			Name:       "commons-lang3",
			Version:    "3.12.0",
			PackageURL: "pkg:maven/org.apache.commons/commons-lang3@3.12.0",
			BOMRef:     "pkg:maven/org.apache.commons/commons-lang3@3.12.0",
		},
		{
			Type:       cyclonedx.ComponentTypeLibrary,
			Name:       "animation",
			Version:    "12.3.1",
			PackageURL: "pkg:npm/%40angular/animation@12.3.1",
			BOMRef:     "pkg:npm/%40angular/animation@12.3.1",
		},
	}
	bom.Components = &components
	sbom := ToModel(bom)
	if len(sbom.Components) != 2 {
		t.Fatalf("unexpected components: %#v", sbom.Components)
	}
	byModule := map[string]model.Component{}
	for _, component := range sbom.Components {
		byModule[component.Module] = component
	}
	if byModule["org.apache.commons:commons-lang3"].Ecosystem != model.EcosystemJava {
		t.Fatalf("maven component not normalised: %#v", byModule)
	}
	if byModule["@angular/animation"].Ecosystem != model.EcosystemNPM {
		t.Fatalf("npm component not normalised: %#v", byModule)
	}
}
