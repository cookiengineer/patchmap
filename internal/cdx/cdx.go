// Package cdx converts between patchmap's domain model and CycloneDX.
package cdx

import (
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"time"

	cyclonedx "github.com/CycloneDX/cyclonedx-go"

	"github.com/cookiengineer/patchmap/pkg/model"
)

// Format identifies a CycloneDX serialisation format.
type Format string

const (
	FormatJSON Format = "json"
	FormatXML  Format = "xml"
)

// ParseFormat validates a format name.
func ParseFormat(value string) (Format, error) {
	switch strings.ToLower(value) {
	case "", "json":
		return FormatJSON, nil
	case "xml":
		return FormatXML, nil
	default:
		return "", fmt.Errorf("unsupported format %q", value)
	}
}

// fileFormat maps the public format to the upstream enum.
func (f Format) fileFormat() cyclonedx.BOMFileFormat {
	if f == FormatXML {
		return cyclonedx.BOMFileFormatXML
	}
	return cyclonedx.BOMFileFormatJSON
}

// Encode writes a BOM in the requested format.
func Encode(w io.Writer, sbom *model.SBOM, format Format) error {
	if sbom == nil {
		return errors.New("nil SBOM")
	}
	bom := FromModel(sbom)
	encoder := cyclonedx.NewBOMEncoder(w, format.fileFormat()).SetPretty(true)
	return encoder.Encode(bom)
}

// Decode reads a BOM in the requested format.
func Decode(r io.Reader, format Format) (*model.SBOM, error) {
	bom := cyclonedx.NewBOM()
	decoder := cyclonedx.NewBOMDecoder(r, format.fileFormat())
	if err := decoder.Decode(bom); err != nil {
		return nil, err
	}
	return ToModel(bom), nil
}

// PURL builds the canonical purl for a component. Maven module names use
// groupId:artifactId in the model; the purl path uses groupId/artifactId.
func PURL(ecosystem model.Ecosystem, module, version string) string {
	kind := purlKind(ecosystem)
	if kind == "" || module == "" {
		return ""
	}
	path := module
	if ecosystem == model.EcosystemJava {
		path = strings.ReplaceAll(module, ":", "/")
	}
	segments := strings.Split(path, "/")
	for index, segment := range segments {
		segments[index] = strings.ReplaceAll(url.PathEscape(segment), "@", "%40")
	}
	base := "pkg:" + kind + "/" + strings.Join(segments, "/")
	if version != "" {
		base += "@" + url.PathEscape(version)
	}
	return base
}

func purlKind(ecosystem model.Ecosystem) string {
	switch ecosystem {
	case model.EcosystemGo:
		return "golang"
	case model.EcosystemJava:
		return "maven"
	case model.EcosystemNPM:
		return "npm"
	case model.EcosystemPyPI:
		return "pypi"
	case model.EcosystemCargo:
		return "cargo"
	case model.EcosystemNuGet:
		return "nuget"
	case model.EcosystemComposer:
		return "composer"
	case model.EcosystemRubyGems:
		return "gem"
	default:
		return ""
	}
}

// GoPURL builds a module purl using the conventions of cyclonedx-gomod.
func GoPURL(module, version, goos, goarch string) string {
	base := "pkg:golang/" + module
	if version != "" {
		base += "@" + version
	}
	qualifiers := make([]string, 0, 3)
	if goarch != "" {
		qualifiers = append(qualifiers, "goarch="+goarch)
	}
	if goos != "" {
		qualifiers = append(qualifiers, "goos="+goos)
	}
	qualifiers = append(qualifiers, "type=module")
	return base + "?" + strings.Join(qualifiers, "&")
}

// GoBOMRef builds the module BOM reference used by cyclonedx-gomod.
func GoBOMRef(module, version string) string {
	base := "pkg:golang/" + module
	if version != "" {
		base += "@" + version
	}
	return base + "?type=module"
}

// ParsePURL extracts the purl type, path, version, and qualifiers.
func ParsePURL(value string) (kind, path, version string, qualifiers map[string]string, err error) {
	qualifiers = make(map[string]string)
	if !strings.HasPrefix(value, "pkg:") {
		return "", "", "", qualifiers, fmt.Errorf("not a purl: %q", value)
	}
	rest := strings.TrimPrefix(value, "pkg:")
	if index := strings.IndexByte(rest, '?'); index >= 0 {
		query := rest[index+1:]
		rest = rest[:index]
		parsed, parseErr := parseQuery(query)
		if parseErr != nil {
			return "", "", "", qualifiers, parseErr
		}
		qualifiers = parsed
	}
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return "", "", "", qualifiers, fmt.Errorf("invalid purl %q", value)
	}
	kind = strings.ToLower(rest[:slash])
	path = rest[slash+1:]
	if path == "" {
		return "", "", "", qualifiers, fmt.Errorf("purl has empty path: %q", value)
	}
	if at := strings.LastIndexByte(path, '@'); at >= 0 {
		version = path[at+1:]
		path = path[:at]
	}
	if decoded, decodeErr := pathUnescape(path); decodeErr == nil {
		path = decoded
	}
	version = strings.ReplaceAll(version, "%2B", "+")
	version = strings.ReplaceAll(version, "%2b", "+")
	return kind, path, version, qualifiers, nil
}

func parseQuery(query string) (map[string]string, error) {
	result := make(map[string]string)
	for _, part := range strings.Split(query, "&") {
		if part == "" {
			continue
		}
		key, value, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("invalid purl qualifier %q", part)
		}
		decodedKey, err := pathUnescape(key)
		if err != nil {
			return nil, err
		}
		decodedValue, err := pathUnescape(value)
		if err != nil {
			return nil, err
		}
		result[decodedKey] = decodedValue
	}
	return result, nil
}

func pathUnescape(value string) (string, error) {
	// net/url.PathUnescape rejects malformed escapes but leaves '+' alone,
	// which is what purls require for versions such as v2.0.0+incompatible.
	return url.PathUnescape(value)
}

// EcosystemFromPURL maps a purl type to a patchmap ecosystem.
func EcosystemFromPURL(value string) model.Ecosystem {
	kind, _, _, _, err := ParsePURL(value)
	if err != nil {
		return ""
	}
	switch kind {
	case "golang":
		return model.EcosystemGo
	case "maven":
		return model.EcosystemJava
	case "npm":
		return model.EcosystemNPM
	case "pypi":
		return model.EcosystemPyPI
	case "cargo":
		return model.EcosystemCargo
	case "nuget":
		return model.EcosystemNuGet
	case "composer":
		return model.EcosystemComposer
	case "gem":
		return model.EcosystemRubyGems
	default:
		return ""
	}
}

// ToModel converts an upstream BOM into the domain model.
func ToModel(bom *cyclonedx.BOM) *model.SBOM {
	result := &model.SBOM{SpecVersion: bom.SpecVersion.String()}

	var main *model.Component
	if bom.Metadata != nil && bom.Metadata.Component != nil {
		converted := componentToModel(*bom.Metadata.Component)
		converted.Main = true
		main = &converted
		result.Main = main
	}

	if bom.Components != nil {
		for _, component := range *bom.Components {
			converted := componentToModel(component)
			result.Components = append(result.Components, converted)
		}
	}

	if bom.Dependencies != nil {
		for _, dependency := range *bom.Dependencies {
			if dependency.Dependencies == nil {
				continue
			}
			for _, target := range *dependency.Dependencies {
				result.Edges = append(result.Edges, model.Edge{From: dependency.Ref, To: target})
			}
		}
	}

	if main != nil {
		for index := range result.Components {
			if hasEdge(result.Edges, main.BOMRef, result.Components[index].BOMRef) {
				result.Components[index].Direct = true
			}
		}
	}

	sort.Slice(result.Components, func(i, j int) bool {
		return result.Components[i].Key() < result.Components[j].Key()
	})
	sort.Slice(result.Edges, func(i, j int) bool {
		if result.Edges[i].From == result.Edges[j].From {
			return result.Edges[i].To < result.Edges[j].To
		}
		return result.Edges[i].From < result.Edges[j].From
	})

	return result
}

func hasEdge(edges []model.Edge, from, to string) bool {
	for _, edge := range edges {
		if edge.From == from && edge.To == to {
			return true
		}
	}
	return false
}

func componentNameFromPURL(kind, path string) string {
	switch kind {
	case "maven":
		// Maven purls use groupId/artifactId, while OSV and display use
		// groupId:artifactId.
		if index := strings.LastIndexByte(path, '/'); index >= 0 {
			return path[:index] + ":" + path[index+1:]
		}
		return path
	default:
		return path
	}
}

func componentToModel(component cyclonedx.Component) model.Component {
	ecosystem := model.Ecosystem("")
	module := component.Name
	version := component.Version
	if component.PackageURL != "" {
		if detected := EcosystemFromPURL(component.PackageURL); detected != "" {
			ecosystem = detected
		}
		if kind, path, purlVersion, _, err := ParsePURL(component.PackageURL); err == nil {
			if path != "" {
				module = componentNameFromPURL(kind, path)
			}
			if purlVersion != "" {
				version = purlVersion
			}
		}
	}

	converted := model.Component{
		Ecosystem:  ecosystem,
		Module:     module,
		Version:    version,
		PURL:       component.PackageURL,
		BOMRef:     component.BOMRef,
		Scope:      model.Scope(component.Scope),
		Properties: make(map[string]string),
	}
	if converted.BOMRef == "" {
		switch {
		case component.PackageURL != "":
			converted.BOMRef = component.PackageURL
		case ecosystem == model.EcosystemGo:
			converted.BOMRef = GoBOMRef(module, version)
		default:
			converted.BOMRef = module + "@" + version
		}
	}
	if converted.PURL == "" && ecosystem == model.EcosystemGo {
		converted.PURL = GoPURL(module, version, "", "")
	}
	if component.Hashes != nil {
		for _, hash := range *component.Hashes {
			converted.Hashes = append(converted.Hashes, model.Hash{Algorithm: string(hash.Algorithm), Value: hash.Value})
		}
	}
	if component.Properties != nil {
		for _, property := range *component.Properties {
			converted.Properties[property.Name] = property.Value
		}
	}
	if converted.Scope == model.ScopeOptional {
		converted.TestOnly = true
	}
	return converted
}

// FromModel converts the domain model to a CycloneDX BOM.
func FromModel(sbom *model.SBOM) *cyclonedx.BOM {
	bom := cyclonedx.NewBOM()
	bom.Metadata = &cyclonedx.Metadata{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	if sbom.Main != nil {
		component := componentFromModel(*sbom.Main)
		component.Type = cyclonedx.ComponentTypeApplication
		bom.Metadata.Component = &component
	}

	components := make([]cyclonedx.Component, 0, len(sbom.Components))
	for _, component := range sbom.Components {
		components = append(components, componentFromModel(component))
	}
	sort.Slice(components, func(i, j int) bool {
		return components[i].BOMRef < components[j].BOMRef
	})
	bom.Components = &components

	dependencies := buildDependencies(sbom)
	bom.Dependencies = &dependencies
	return bom
}

func buildDependencies(sbom *model.SBOM) []cyclonedx.Dependency {
	grouped := make(map[string][]string)
	for _, edge := range sbom.Edges {
		grouped[edge.From] = append(grouped[edge.From], edge.To)
	}
	refs := make([]string, 0, len(grouped)+len(sbom.Components)+1)
	seen := make(map[string]bool)
	addRef := func(ref string) {
		if ref == "" || seen[ref] {
			return
		}
		seen[ref] = true
		refs = append(refs, ref)
	}
	if sbom.Main != nil {
		addRef(componentFromModel(*sbom.Main).BOMRef)
	}
	for _, component := range sbom.Components {
		addRef(componentFromModel(component).BOMRef)
	}
	for ref := range grouped {
		addRef(ref)
	}
	sort.Strings(refs)

	result := make([]cyclonedx.Dependency, 0, len(refs))
	for _, ref := range refs {
		dependency := cyclonedx.Dependency{Ref: ref}
		if targets := grouped[ref]; len(targets) > 0 {
			sort.Strings(targets)
			dependency.Dependencies = &targets
		}
		result = append(result, dependency)
	}
	return result
}

func componentFromModel(component model.Component) cyclonedx.Component {
	purl := component.PURL
	if purl == "" {
		if component.Ecosystem == model.EcosystemGo {
			purl = GoPURL(component.Module, component.Version, "", "")
		} else {
			purl = PURL(component.Ecosystem, component.Module, component.Version)
		}
	}
	bomRef := component.BOMRef
	if bomRef == "" {
		if component.Ecosystem == model.EcosystemGo {
			bomRef = GoBOMRef(component.Module, component.Version)
		} else if purl != "" {
			bomRef = purl
		} else {
			bomRef = component.Module + "@" + component.Version
		}
	}
	converted := cyclonedx.Component{
		BOMRef:     bomRef,
		Type:       cyclonedx.ComponentTypeLibrary,
		Name:       component.Module,
		Version:    component.Version,
		PackageURL: purl,
		Scope:      cyclonedx.Scope(component.Scope),
	}
	if component.Main {
		converted.Type = cyclonedx.ComponentTypeApplication
	}
	if len(component.Hashes) > 0 {
		hashes := make([]cyclonedx.Hash, 0, len(component.Hashes))
		for _, hash := range component.Hashes {
			hashes = append(hashes, cyclonedx.Hash{Algorithm: cyclonedx.HashAlgorithm(hash.Algorithm), Value: hash.Value})
		}
		converted.Hashes = &hashes
	}
	if len(component.Properties) > 0 {
		names := make([]string, 0, len(component.Properties))
		for name := range component.Properties {
			names = append(names, name)
		}
		sort.Strings(names)
		properties := make([]cyclonedx.Property, 0, len(names))
		for _, name := range names {
			properties = append(properties, cyclonedx.Property{Name: name, Value: component.Properties[name]})
		}
		converted.Properties = &properties
	}
	return converted
}

// ToVulnerability converts a finding for a specific component reference.
func ToVulnerability(finding model.Finding, componentRef string) cyclonedx.Vulnerability {
	vulnerability := cyclonedx.Vulnerability{
		ID:             finding.ID,
		Description:    finding.Details,
		Detail:         finding.Details,
		Recommendation: "",
	}
	if finding.Summary != "" {
		vulnerability.Description = finding.Summary
	}
	ratings := make([]cyclonedx.VulnerabilityRating, 0, len(finding.CVSS)+1)
	for _, vector := range finding.CVSS {
		ratings = append(ratings, cyclonedx.VulnerabilityRating{
			Method: cyclonedx.ScoringMethodCVSSv31,
			Vector: vector,
		})
	}
	if finding.Severity != "" {
		ratings = append(ratings, cyclonedx.VulnerabilityRating{Severity: severityFromString(finding.Severity)})
	}
	if len(ratings) > 0 {
		vulnerability.Ratings = &ratings
	}
	references := make([]cyclonedx.VulnerabilityReference, 0, len(finding.Aliases))
	for _, alias := range finding.Aliases {
		references = append(references, cyclonedx.VulnerabilityReference{ID: alias})
	}
	if len(references) > 0 {
		vulnerability.References = &references
	}
	if componentRef != "" {
		affects := []cyclonedx.Affects{{Ref: componentRef}}
		vulnerability.Affects = &affects
	}
	return vulnerability
}

func severityFromString(value string) cyclonedx.Severity {
	switch strings.ToLower(value) {
	case "critical":
		return cyclonedx.SeverityCritical
	case "high":
		return cyclonedx.SeverityHigh
	case "moderate", "medium":
		return cyclonedx.SeverityMedium
	case "low":
		return cyclonedx.SeverityLow
	case "info":
		return cyclonedx.SeverityInfo
	case "none":
		return cyclonedx.SeverityNone
	default:
		return cyclonedx.SeverityUnknown
	}
}
