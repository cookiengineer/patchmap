package e2e

import (
	"bytes"
	"strings"
	"testing"

	"github.com/cookiengineer/patchmap/internal/cdx"
)

func TestExternalSBOM(t *testing.T) {
	tests := []struct {
		example     string
		generator   string
		mainPURL    string
		component   string
		allowNoMain bool
	}{
		{example: "java-maven", generator: "maven", mainPURL: "pkg:maven/com.example/patchmap-maven-example@1.0.0", component: "pkg:maven/org.slf4j/slf4j-api@2.0.13"},
		{example: "java-gradle", generator: "gradle", mainPURL: "pkg:maven/com.example/patchmap-gradle-example@1.0.0", component: "pkg:maven/org.slf4j/slf4j-api@2.0.13"},
		{example: "npm", generator: "npm", mainPURL: "pkg:npm/patchmap-npm-example@1.0.0", component: "pkg:npm/lodash@4.17.21"},
		{example: "python", generator: "python", component: "pkg:pypi/requests@2.31.0", allowNoMain: true},
		{example: "cargo", generator: "cargo", mainPURL: "pkg:cargo/patchmap-cargo-example@1.0.0", component: "pkg:cargo/serde@1.0.200"},
		{example: "nuget", generator: "nuget", mainPURL: "pkg:nuget/com.example.patchmap-nuget-example@1.0.0", component: "pkg:nuget/Newtonsoft.Json@13.0.3"},
		{example: "composer", generator: "composer", mainPURL: "pkg:composer/patchmap/composer-example@1.0.0", component: "pkg:composer/monolog/monolog@3.6.0"},
		{example: "ruby", generator: "gem", mainPURL: "pkg:gem/patchmap-ruby-example@1.0.0", component: "pkg:gem/rack@3.0.0"},
	}
	for _, test := range tests {
		t.Run(test.example, func(t *testing.T) {
			image := manager.build(t, test.example)
			result := manager.run(t, image, "sbom", "--generator", test.generator, ".")
			if result.ExitCode != 0 {
				t.Fatalf("sbom exit %d\nstdout:\n%s\nstderr:\n%s", result.ExitCode, result.Stdout, result.Stderr)
			}
			sbom, err := cdx.Decode(bytes.NewReader([]byte(result.Stdout)), cdx.FormatJSON)
			if err != nil {
				t.Fatalf("decode SBOM: %v\n%s", err, result.Stdout)
			}
			if test.mainPURL != "" {
				if sbom.Main == nil || !strings.HasPrefix(sbom.Main.PURL, test.mainPURL) {
					t.Fatalf("unexpected main component: %#v", sbom.Main)
				}
			} else if !test.allowNoMain && sbom.Main == nil {
				t.Fatal("missing main component")
			}
			found := false
			for _, component := range sbom.Components {
				if strings.HasPrefix(component.PURL, test.component) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("missing component %s: %#v", test.component, sbom.Components)
			}
		})
	}
}
