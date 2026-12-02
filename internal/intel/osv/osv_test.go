package osv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cookiengineer/patchmap/internal/cache"
	"github.com/cookiengineer/patchmap/pkg/model"
)

func TestOSVEcosystemMapping(t *testing.T) {
	tests := map[model.Ecosystem]string{
		model.EcosystemGo:       "Go",
		model.EcosystemJava:     "Maven",
		model.EcosystemNPM:      "npm",
		model.EcosystemPyPI:     "PyPI",
		model.EcosystemCargo:    "crates.io",
		model.EcosystemNuGet:    "NuGet",
		model.EcosystemComposer: "Packagist",
		model.EcosystemRubyGems: "RubyGems",
	}
	for ecosystem, want := range tests {
		got, ok := OSVEcosystem(ecosystem)
		if !ok || got != want {
			t.Errorf("OSVEcosystem(%s) = %q, %t; want %q", ecosystem, got, ok, want)
		}
	}
}

func TestClientQueriesEcosystemVersionScoped(t *testing.T) {
	var body map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_ = json.NewDecoder(request.Body).Decode(&body)
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"vulns": []Advisory{{
				ID: "RUSTSEC-TEST",
				Affected: []Affected{{
					Package: AffectedPackage{Name: "serde", Ecosystem: "crates.io"},
					Ranges:  []Range{{Type: "SEMVER", Events: []map[string]string{{"introduced": "0"}, {"fixed": "1.2.3"}}}},
				}},
			}},
		})
	}))
	defer server.Close()

	store, err := cache.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	client := New(server.URL, store, false)
	findings, err := client.FindingsForEcosystem(context.Background(), model.EcosystemCargo, "serde", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("unexpected findings: %#v", findings)
	}
	packageValue, _ := body["package"].(map[string]any)
	if packageValue["ecosystem"] != "crates.io" || packageValue["name"] != "serde" {
		t.Fatalf("unexpected query body: %#v", body)
	}
	if body["version"] != "1.0.0" {
		t.Fatalf("version not included in query: %#v", body)
	}
}

func TestRangeAffectsGoVersionsWithoutPrefix(t *testing.T) {
	affectedRange := Range{
		Type: "SEMVER",
		Events: []map[string]string{
			{"introduced": "0"},
			{"fixed": "0.31.0"},
		},
	}
	if !rangeAffects(affectedRange, "v0.30.0") {
		t.Fatal("v0.30.0 should be affected")
	}
	if rangeAffects(affectedRange, "v0.31.0") {
		t.Fatal("v0.31.0 should not be affected")
	}
	if !rangeAffects(affectedRange, "v0.0.0-20200101000000-abcdefabcdef") {
		t.Fatal("pseudo-version should be affected")
	}
}

func TestFindingsForAndDedupe(t *testing.T) {
	advisories := []Advisory{
		{
			ID:      "GHSA-test-1",
			Summary: "first",
			Aliases: []string{"CVE-2024-1", "GO-2024-1"},
			Affected: []Affected{{
				Package: AffectedPackage{Name: "example.com/dep", Ecosystem: "Go"},
				Ranges:  []Range{{Type: "SEMVER", Events: []map[string]string{{"introduced": "0"}, {"fixed": "1.2.0"}}}},
				EcosystemSpecific: EcosystemSpecific{Imports: []Import{{
					Path:    "example.com/dep/pkg",
					Symbols: []string{"ServerConfig.PublicKeyCallback", "NewServerConn"},
				}}},
			}},
		},
		{
			ID:      "GO-2024-1",
			Summary: "duplicate",
			Aliases: []string{"CVE-2024-1", "GHSA-test-1"},
			Affected: []Affected{{
				Package: AffectedPackage{Name: "example.com/dep", Ecosystem: "Go"},
				Ranges:  []Range{{Type: "SEMVER", Events: []map[string]string{{"introduced": "0"}, {"fixed": "1.2.1"}}}},
			}},
		},
	}

	findings := FindingsFor(advisories, "example.com/dep", "v1.1.0")
	if len(findings) != 1 {
		t.Fatalf("expected one deduplicated finding, got %d: %#v", len(findings), findings)
	}
	finding := findings[0]
	if finding.Module != "example.com/dep" {
		t.Fatalf("module not set: %#v", finding)
	}
	if !contains(finding.FixedVersions, "v1.2.0") || !contains(finding.FixedVersions, "v1.2.1") {
		t.Fatalf("fixed versions not merged: %#v", finding.FixedVersions)
	}
	if len(finding.AffectedSymbols) != 2 {
		t.Fatalf("expected two affected symbols, got %#v", finding.AffectedSymbols)
	}
	if finding.AffectedSymbols[0].Key() != "example.com/dep/pkg:NewServerConn" &&
		finding.AffectedSymbols[1].Key() != "example.com/dep/pkg:NewServerConn" {
		t.Fatalf("function symbol not parsed: %#v", finding.AffectedSymbols)
	}
	if findings := FindingsFor(advisories, "example.com/dep", "v1.2.1"); len(findings) != 0 {
		t.Fatalf("expected no finding at fixed version, got %#v", findings)
	}
}

func TestClientQueriesAndCaches(t *testing.T) {
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests++
		if request.URL.Path != "/v1/query" {
			t.Fatalf("unexpected path %s", request.URL.Path)
		}
		_ = json.NewEncoder(writer).Encode(map[string]any{
			"vulns": []Advisory{{
				ID:      "GO-TEST-1",
				Summary: "test",
				Affected: []Affected{{
					Package: AffectedPackage{Name: "example.com/dep", Ecosystem: "Go"},
					Ranges:  []Range{{Type: "SEMVER", Events: []map[string]string{{"introduced": "0"}, {"fixed": "1.0.1"}}}},
				}},
			}},
		})
	}))
	defer server.Close()

	store, err := cache.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	client := New(server.URL, store, false)
	findings, err := client.FindingsFor(context.Background(), "example.com/dep", "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("expected one finding, got %#v", findings)
	}
	if _, err := client.FindingsFor(context.Background(), "example.com/dep", "v1.0.0"); err != nil {
		t.Fatal(err)
	}
	if requests != 1 {
		t.Fatalf("expected one HTTP request due to cache, got %d", requests)
	}
}

func TestClientOfflineRequiresCache(t *testing.T) {
	store, err := cache.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	client := New("http://127.0.0.1:1", store, true)
	_, err = client.Advisories(context.Background(), "example.com/dep")
	if err != ErrOffline {
		t.Fatalf("expected ErrOffline, got %v", err)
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
