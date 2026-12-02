// Package model contains the language-neutral domain types used by patchmap.
package model

// Ecosystem identifies a package ecosystem.
type Ecosystem string

const (
	EcosystemGo       Ecosystem = "go"
	EcosystemJava     Ecosystem = "java"
	EcosystemNPM      Ecosystem = "npm"
	EcosystemPyPI     Ecosystem = "pypi"
	EcosystemCargo    Ecosystem = "cargo"
	EcosystemNuGet    Ecosystem = "nuget"
	EcosystemComposer Ecosystem = "composer"
	EcosystemRubyGems Ecosystem = "gem"
)

// Scope is the CycloneDX component scope.
type Scope string

const (
	ScopeRequired Scope = "required"
	ScopeOptional Scope = "optional"
	ScopeExcluded Scope = "excluded"
)

// Hash is a component checksum.
type Hash struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

// Component identifies one dependency in an SBOM.
type Component struct {
	Ecosystem  Ecosystem         `json:"ecosystem"`
	Module     string            `json:"module"`
	Version    string            `json:"version,omitempty"`
	PURL       string            `json:"purl,omitempty"`
	BOMRef     string            `json:"bom_ref,omitempty"`
	Scope      Scope             `json:"scope,omitempty"`
	Direct     bool              `json:"direct"`
	Main       bool              `json:"main"`
	TestOnly   bool              `json:"test_only"`
	Hashes     []Hash            `json:"hashes,omitempty"`
	Properties map[string]string `json:"properties,omitempty"`
}

// Coordinates returns module@version, or just module if version is empty.
func (c Component) Coordinates() string {
	if c.Version == "" {
		return c.Module
	}
	return c.Module + "@" + c.Version
}

// Key returns a stable identity for maps. The purl is preferred because it
// includes qualifiers; otherwise the module coordinates are used.
func (c Component) Key() string {
	if c.PURL != "" {
		return c.PURL
	}
	return string(c.Ecosystem) + ":" + c.Coordinates()
}

// Edge is one dependency edge between two BOM references.
type Edge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// SBOM is the language-neutral form of a CycloneDX BOM.
type SBOM struct {
	Main        *Component  `json:"main,omitempty"`
	Components  []Component `json:"components"`
	Edges       []Edge      `json:"edges,omitempty"`
	Source      string      `json:"source,omitempty"`
	SpecVersion string      `json:"spec_version"`
}

// Release is one published version of a module.
type Release struct {
	Module     string `json:"module"`
	Version    string `json:"version"`
	Time       string `json:"published_at,omitempty"`
	Retracted  bool   `json:"retracted"`
	Prerelease bool   `json:"prerelease"`
	Pseudo     bool   `json:"pseudo"`
}

// Source is an extracted module source tree and its metadata.
type Source struct {
	Component Component `json:"component"`
	Dir       string    `json:"dir"`
	ZipPath   string    `json:"zip_path,omitempty"`
	ModPath   string    `json:"mod_path,omitempty"`
	Sum       string    `json:"sum,omitempty"`
}

// Repository describes the requiring source tree.
type Repository struct {
	Dir        string `json:"dir"`
	ModulePath string `json:"module_path,omitempty"`
	GoVersion  string `json:"go_version,omitempty"`
}

// SymbolKind classifies an API symbol.
type SymbolKind string

const (
	SymbolPackage         SymbolKind = "package"
	SymbolFunc            SymbolKind = "func"
	SymbolMethod          SymbolKind = "method"
	SymbolType            SymbolKind = "type"
	SymbolConst           SymbolKind = "const"
	SymbolVar             SymbolKind = "var"
	SymbolField           SymbolKind = "field"
	SymbolInterfaceMethod SymbolKind = "interface_method"
	SymbolUnknown         SymbolKind = "unknown"
)

// SymbolRef is the stable identity of a symbol.
type SymbolRef struct {
	Package  string     `json:"package"`
	Receiver string     `json:"receiver,omitempty"`
	Name     string     `json:"name"`
	Kind     SymbolKind `json:"kind"`
}

// Key returns pkg:Name or pkg:Receiver.Name.
func (r SymbolRef) Key() string {
	if r.Receiver == "" {
		return r.Package + ":" + r.Name
	}
	return r.Package + ":" + r.Receiver + "." + r.Name
}

// Field is an exported struct field.
type Field struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Tag      string `json:"tag,omitempty"`
	Embedded bool   `json:"embedded"`
	Exported bool   `json:"exported"`
}

// Location is a source position relative to a source root.
type Location struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}

// Symbol is one exported API element.
type Symbol struct {
	Ref                 SymbolRef `json:"ref"`
	Signature           string    `json:"signature"`
	TypeSignature       string    `json:"type_signature,omitempty"`
	TypeParams          string    `json:"type_params,omitempty"`
	TypeParamsSignature string    `json:"type_params_signature,omitempty"`
	Underlying          string    `json:"underlying,omitempty"`
	Alias               bool      `json:"alias"`
	Fields              []Field   `json:"fields,omitempty"`
	Embeds              []string  `json:"embeds,omitempty"`
	Doc                 string    `json:"doc,omitempty"`
	Deprecated          bool      `json:"deprecated"`
	BodyHash            string    `json:"body_hash,omitempty"`
	Position            Location  `json:"position"`
}

// PackageSnapshot is the exported API of one package.
type PackageSnapshot struct {
	ImportPath string   `json:"import_path"`
	Name       string   `json:"name"`
	Files      []string `json:"files,omitempty"`
	Symbols    []Symbol `json:"symbols,omitempty"`
}

// Snapshot is the complete API state of a module release for one platform.
type Snapshot struct {
	SchemaVersion int               `json:"schema_version"`
	Component     Component         `json:"component"`
	ModulePath    string            `json:"module_path"`
	GoVersion     string            `json:"go_version,omitempty"`
	GOOS          string            `json:"goos"`
	GOARCH        string            `json:"goarch"`
	Extractor     string            `json:"extractor"`
	Packages      []PackageSnapshot `json:"packages"`
	Hash          string            `json:"hash"`
}

// ChangeKind is the kind of API change.
type ChangeKind string

const (
	ChangeAdded       ChangeKind = "added"
	ChangeRemoved     ChangeKind = "removed"
	ChangeChanged     ChangeKind = "changed"
	ChangeBodyChanged ChangeKind = "body_changed"
)

// ChangeCategory explains what changed.
type ChangeCategory string

const (
	CategoryAPI       ChangeCategory = "api"
	CategorySignature ChangeCategory = "signature"
	CategoryType      ChangeCategory = "type"
	CategoryField     ChangeCategory = "field"
	CategoryInterface ChangeCategory = "interface"
	CategoryConst     ChangeCategory = "const"
	CategoryBody      ChangeCategory = "body"
	CategoryDocs      ChangeCategory = "docs"
	CategoryBuild     ChangeCategory = "build"
)

// SymbolChange describes one changed symbol.
type SymbolChange struct {
	Ref         SymbolRef      `json:"ref"`
	Kind        ChangeKind     `json:"kind"`
	Category    ChangeCategory `json:"category"`
	Before      *Symbol        `json:"before,omitempty"`
	After       *Symbol        `json:"after,omitempty"`
	Breaking    bool           `json:"breaking"`
	BodyChanged bool           `json:"body_changed"`
	Details     []string       `json:"details,omitempty"`
}

// PackageDiff groups changes by package.
type PackageDiff struct {
	Package string         `json:"package"`
	Changes []SymbolChange `json:"changes"`
}

// DiffSummary contains aggregate counts.
type DiffSummary struct {
	Packages    int `json:"packages"`
	Added       int `json:"added"`
	Removed     int `json:"removed"`
	Changed     int `json:"changed"`
	BodyChanged int `json:"body_changed"`
	Breaking    int `json:"breaking"`
}

// APIDiff is the exported API difference between two releases.
type APIDiff struct {
	Module   string        `json:"module"`
	From     string        `json:"from"`
	To       string        `json:"to"`
	Packages []PackageDiff `json:"packages,omitempty"`
	Summary  DiffSummary   `json:"summary"`
}

// UsageRef is one reference to a symbol in the requiring repository.
type UsageRef struct {
	Symbol   SymbolRef `json:"symbol"`
	File     string    `json:"file"`
	Line     int       `json:"line"`
	Column   int       `json:"column"`
	Function string    `json:"function,omitempty"`
	InTest   bool      `json:"in_test"`
	Called   bool      `json:"called"`
}

// UsageIndex maps symbol keys to their uses.
type UsageIndex struct {
	ModulePath      string                `json:"module_path"`
	Packages        map[string][]string   `json:"packages,omitempty"`
	Symbols         map[string][]UsageRef `json:"symbols,omitempty"`
	UnkeyedLiterals map[string][]UsageRef `json:"unkeyed_literals,omitempty"`
	Implementations map[string][]UsageRef `json:"implementations,omitempty"`
	LoadErrors      []string              `json:"load_errors,omitempty"`
}

// Reference is a vulnerability reference.
type Reference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// Reachability describes how an advisory relates to the analysed source.
type Reachability string

const (
	ReachabilityUsed        Reachability = "used"
	ReachabilityImported    Reachability = "imported"
	ReachabilityNotImported Reachability = "not_imported"
	ReachabilityUnknown     Reachability = "unknown"
)

// Finding is one vulnerability affecting a component.
type Finding struct {
	ID               string       `json:"id"`
	Module           string       `json:"module"`
	Aliases          []string     `json:"aliases,omitempty"`
	Summary          string       `json:"summary,omitempty"`
	Details          string       `json:"details,omitempty"`
	Severity         string       `json:"severity,omitempty"`
	CVSS             []string     `json:"cvss,omitempty"`
	FixedVersions    []string     `json:"fixed_versions,omitempty"`
	AffectedPackages []string     `json:"affected_packages,omitempty"`
	AffectedSymbols  []SymbolRef  `json:"affected_symbols,omitempty"`
	References       []Reference  `json:"references,omitempty"`
	Locations        []UsageRef   `json:"locations,omitempty"`
	Reachability     Reachability `json:"reachability"`
	Modified         string       `json:"modified,omitempty"`
}

// DeltaKind describes the semantic version distance.
type DeltaKind string

const (
	DeltaPatch      DeltaKind = "patch"
	DeltaMinor      DeltaKind = "minor"
	DeltaMajor      DeltaKind = "major"
	DeltaPrerelease DeltaKind = "prerelease"
	DeltaUnknown    DeltaKind = "unknown"
	DeltaDowngrade  DeltaKind = "downgrade"
)

// Delta is the distance between two versions.
type Delta struct {
	Kind DeltaKind `json:"kind"`
}

// Verdict is the compatibility conclusion for one candidate.
type Verdict string

const (
	VerdictCompatible           Verdict = "compatible"
	VerdictCompatibleWithCaveat Verdict = "compatible_with_caveats"
	VerdictIncompatible         Verdict = "incompatible"
	VerdictUnknown              Verdict = "unknown"
)

// Confidence expresses how complete the analysis was.
type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

// Reason is a human-readable justification for a verdict.
type Reason struct {
	Code      string     `json:"code"`
	Message   string     `json:"message"`
	Symbol    *SymbolRef `json:"symbol,omitempty"`
	Locations []UsageRef `json:"locations,omitempty"`
}

// Recommendation is the analysis result for one component/candidate pair.
type Recommendation struct {
	Component  Component      `json:"component"`
	Current    Release        `json:"current"`
	Candidate  Release        `json:"candidate"`
	Delta      Delta          `json:"delta"`
	Diff       *APIDiff       `json:"diff,omitempty"`
	Impact     []SymbolChange `json:"impact,omitempty"`
	Fixed      []Finding      `json:"fixed,omitempty"`
	Remaining  []Finding      `json:"remaining,omitempty"`
	Verdict    Verdict        `json:"verdict"`
	Confidence Confidence     `json:"confidence"`
	Reasons    []Reason       `json:"reasons,omitempty"`
	Summary    string         `json:"summary,omitempty"`
}

// ComponentReport groups results for one SBOM component.
type ComponentReport struct {
	Component       Component        `json:"component"`
	Latest          Release          `json:"latest"`
	CurrentFindings []Finding        `json:"current_findings,omitempty"`
	Recommendations []Recommendation `json:"recommendations,omitempty"`
}

// Report is a complete patchmap analysis report.
type Report struct {
	SchemaVersion string            `json:"schema_version"`
	Repository    string            `json:"repository"`
	SBOM          *SBOM             `json:"sbom,omitempty"`
	Components    []ComponentReport `json:"components"`
	Findings      []Finding         `json:"findings,omitempty"`
	Warnings      []string          `json:"warnings,omitempty"`
}

// Diagnostic is a linter-style source finding.
type Diagnostic struct {
	File      string     `json:"file"`
	Line      int        `json:"line"`
	Column    int        `json:"column"`
	EndLine   int        `json:"end_line,omitempty"`
	EndColumn int        `json:"end_column,omitempty"`
	Severity  string     `json:"severity"`
	Code      string     `json:"code"`
	Message   string     `json:"message"`
	Component Component  `json:"component"`
	Symbol    *SymbolRef `json:"symbol,omitempty"`
	Old       string     `json:"old,omitempty"`
	New       string     `json:"new,omitempty"`
	Details   []string   `json:"details,omitempty"`
	Candidate Release    `json:"candidate"`
	FindingID string     `json:"finding_id,omitempty"`
}
