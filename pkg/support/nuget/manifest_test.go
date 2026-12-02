package nuget

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/cookiengineer/patchmap/pkg/support/sbom"
)

func TestManifestGenerateFromLock(t *testing.T) {
	root := t.TempDir()
	project := `<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <AssemblyName>Demo</AssemblyName>
    <PackageId>Example.Demo</PackageId>
    <Version>1.2.3</Version>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="13.0.3" />
  </ItemGroup>
</Project>`
	lock := `{
  "version": 1,
  "dependencies": {
    "net8.0": {
      "Newtonsoft.Json": {
        "type": "Direct",
        "requested": "[13.0.3, )",
        "resolved": "13.0.3",
        "contentHash": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
        "dependencies": {}
      }
    }
  }
}`
	if err := os.WriteFile(filepath.Join(root, "Demo.csproj"), []byte(project), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "packages.lock.json"), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := NewManifest().Generate(context.Background(), root, sbom.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if result.SBOM.Main == nil || result.SBOM.Main.Module != "Example.Demo" || result.SBOM.Main.Version != "1.2.3" {
		t.Fatalf("unexpected main: %#v", result.SBOM.Main)
	}
	if len(result.SBOM.Components) != 1 {
		t.Fatalf("unexpected components: %#v", result.SBOM.Components)
	}
	component := result.SBOM.Components[0]
	if component.Module != "Newtonsoft.Json" || component.PURL != "pkg:nuget/Newtonsoft.Json@13.0.3" {
		t.Fatalf("unexpected component: %#v", component)
	}
	if !component.Direct || len(component.Hashes) != 1 || component.Hashes[0].Algorithm != "SHA-512" {
		t.Fatalf("component metadata missing: %#v", component)
	}
	if len(result.SBOM.Edges) == 0 || result.SBOM.Edges[0].From != result.SBOM.Main.BOMRef {
		t.Fatalf("main edge missing: %#v", result.SBOM.Edges)
	}
}

func TestManifestGenerateFromProjectWithoutLock(t *testing.T) {
	root := t.TempDir()
	project := `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><AssemblyName>Demo</AssemblyName></PropertyGroup><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>`
	if err := os.WriteFile(filepath.Join(root, "Demo.csproj"), []byte(project), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := NewManifest().Generate(context.Background(), root, sbom.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.SBOM.Components) != 1 || !result.SBOM.Components[0].Direct {
		t.Fatalf("unexpected components: %#v", result.SBOM.Components)
	}
	if len(result.Warnings) == 0 {
		t.Fatal("expected a missing-lockfile warning")
	}
}
