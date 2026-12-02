// Package osv implements an OSV vulnerability client for patchmap.
package osv

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/cookiengineer/patchmap/internal/cache"
	"github.com/cookiengineer/patchmap/internal/release"
	"github.com/cookiengineer/patchmap/pkg/model"
)

// ErrOffline indicates that offline mode is enabled and no cached data exists.
var ErrOffline = errors.New("offline mode: OSV data is not cached")

// Client queries OSV.
type Client struct {
	BaseURL string
	HTTP    *http.Client
	Cache   *cache.Store
	Offline bool
	TTL     time.Duration
}

type cachedAdvisories struct {
	FetchedAt  time.Time  `json:"fetched_at"`
	Advisories []Advisory `json:"advisories"`
}

// Advisory is the subset of an OSV record patchmap uses.
type Advisory struct {
	ID               string         `json:"id"`
	Summary          string         `json:"summary"`
	Details          string         `json:"details"`
	Aliases          []string       `json:"aliases"`
	Modified         string         `json:"modified"`
	Severity         []Severity     `json:"severity"`
	Affected         []Affected     `json:"affected"`
	References       []Reference    `json:"references"`
	DatabaseSpecific map[string]any `json:"database_specific"`
}

// Severity is an OSV severity entry.
type Severity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

// Affected describes one affected package.
type Affected struct {
	Package           AffectedPackage   `json:"package"`
	Ranges            []Range           `json:"ranges"`
	Versions          []string          `json:"versions"`
	EcosystemSpecific EcosystemSpecific `json:"ecosystem_specific"`
}

// AffectedPackage is the package identity inside an advisory.
type AffectedPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
	PURL      string `json:"purl"`
}

// Range is one OSV affected range.
type Range struct {
	Type   string              `json:"type"`
	Events []map[string]string `json:"events"`
}

// EcosystemSpecific contains ecosystem-specific reachability data.
type EcosystemSpecific struct {
	Imports []Import `json:"imports"`
}

// Import maps an advisory to package paths and symbols.
type Import struct {
	Path    string   `json:"path"`
	Symbols []string `json:"symbols"`
}

// Reference is an advisory reference.
type Reference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

// New creates an OSV client.
func New(baseURL string, store *cache.Store, offline bool) *Client {
	if baseURL == "" {
		baseURL = "https://api.osv.dev"
	}
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		HTTP:    &http.Client{Timeout: 60 * time.Second},
		Cache:   store,
		Offline: offline,
		TTL:     24 * time.Hour,
	}
}

// OSVEcosystem returns the OSV ecosystem name for a patchmap ecosystem.
func OSVEcosystem(ecosystem model.Ecosystem) (string, bool) {
	switch ecosystem {
	case "", model.EcosystemGo:
		return "Go", true
	case model.EcosystemJava:
		return "Maven", true
	case model.EcosystemNPM:
		return "npm", true
	case model.EcosystemPyPI:
		return "PyPI", true
	case model.EcosystemCargo:
		return "crates.io", true
	case model.EcosystemNuGet:
		return "NuGet", true
	case model.EcosystemComposer:
		return "Packagist", true
	case model.EcosystemRubyGems:
		return "RubyGems", true
	default:
		return "", false
	}
}

// Advisories returns all advisories for a Go module.
func (c *Client) Advisories(ctx context.Context, modulePath string) ([]Advisory, error) {
	return c.AdvisoriesFor(ctx, model.EcosystemGo, modulePath)
}

// AdvisoriesFor returns all advisories for a package in an ecosystem.
func (c *Client) AdvisoriesFor(ctx context.Context, ecosystem model.Ecosystem, name string) ([]Advisory, error) {
	return c.query(ctx, ecosystem, name, "")
}

// FindingsFor returns deduplicated findings affecting a specific Go version.
func (c *Client) FindingsFor(ctx context.Context, modulePath, version string) ([]model.Finding, error) {
	return c.FindingsForEcosystem(ctx, model.EcosystemGo, modulePath, version)
}

// FindingsForEcosystem returns deduplicated findings for an ecosystem package
// version. Non-Go queries are version-scoped so OSV applies the ecosystem's
// native version ordering.
func (c *Client) FindingsForEcosystem(ctx context.Context, ecosystem model.Ecosystem, name, version string) ([]model.Finding, error) {
	if ecosystem == "" || ecosystem == model.EcosystemGo {
		advisories, err := c.AdvisoriesFor(ctx, model.EcosystemGo, name)
		if err != nil {
			return nil, err
		}
		return FindingsFor(advisories, name, version), nil
	}
	advisories, err := c.query(ctx, ecosystem, name, version)
	if err != nil {
		return nil, err
	}
	// The OSV server already applied the ecosystem's version rules.
	return findingsFromAdvisories(advisories, ecosystem, name, version, true), nil
}

func (c *Client) query(ctx context.Context, ecosystem model.Ecosystem, name, version string) ([]Advisory, error) {
	osvEcosystem, ok := OSVEcosystem(ecosystem)
	if !ok {
		return nil, fmt.Errorf("osv: unsupported ecosystem %q", ecosystem)
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("osv: empty package name")
	}
	cacheKey := osvCacheKey(ecosystem, osvEcosystem, name, version)
	if c.Cache != nil {
		var cached cachedAdvisories
		if err := c.Cache.ReadJSON(cacheKey, &cached); err == nil {
			if c.Offline || time.Since(cached.FetchedAt) < c.TTL {
				return cached.Advisories, nil
			}
		}
	}
	if c.Offline {
		return nil, ErrOffline
	}

	requestBody := map[string]any{
		"package": map[string]string{
			"ecosystem": osvEcosystem,
			"name":      name,
		},
	}
	if version != "" {
		requestBody["version"] = version
	}
	data, err := json.Marshal(requestBody)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/query", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "patchmap/0.1")
	response, err := c.HTTP.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		return nil, fmt.Errorf("osv returned %s: %s", response.Status, strings.TrimSpace(string(body)))
	}
	var envelope struct {
		Vulns []Advisory `json:"vulns"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 64<<20)).Decode(&envelope); err != nil {
		return nil, err
	}
	for index := range envelope.Vulns {
		envelope.Vulns[index].Affected = filterAffected(envelope.Vulns[index].Affected, osvEcosystem, name)
	}
	sort.Slice(envelope.Vulns, func(i, j int) bool { return envelope.Vulns[i].ID < envelope.Vulns[j].ID })
	if c.Cache != nil {
		_ = c.Cache.WriteJSON(cachedAdvisories{FetchedAt: time.Now().UTC(), Advisories: envelope.Vulns}, cacheKey...)
	}
	return envelope.Vulns, nil
}

func osvCacheKey(ecosystem model.Ecosystem, osvEcosystem, name, version string) []string {
	sum := sha256.Sum256([]byte(name))
	nameKey := hex.EncodeToString(sum[:])
	key := []string{"osv", string(ecosystem), nameKey}
	if version != "" {
		versionSum := sha256.Sum256([]byte(version))
		key = append(key, hex.EncodeToString(versionSum[:])+".json")
	} else {
		key = append(key, "package.json")
	}
	return key
}

// FindingsFor converts matching advisories into deduplicated Go findings.
func FindingsFor(advisories []Advisory, modulePath, version string) []model.Finding {
	return findingsFromAdvisories(advisories, model.EcosystemGo, modulePath, version, false)
}

func findingsFromAdvisories(advisories []Advisory, ecosystem model.Ecosystem, modulePath, version string, assumeAffected bool) []model.Finding {
	findings := make([]model.Finding, 0)
	for _, advisory := range advisories {
		if !assumeAffected && !advisoryAffectsEcosystem(ecosystem, advisory, modulePath, version) {
			continue
		}
		findings = append(findings, advisoryToFinding(advisory, ecosystem, modulePath))
	}
	return dedupeFindings(findings)
}

func filterGoAffected(affected []Affected, modulePath string) []Affected {
	return filterAffected(affected, "Go", modulePath)
}

func filterAffected(affected []Affected, osvEcosystem, name string) []Affected {
	result := make([]Affected, 0, len(affected))
	for _, entry := range affected {
		if entry.Package.Ecosystem != "" && !strings.EqualFold(entry.Package.Ecosystem, osvEcosystem) {
			continue
		}
		if entry.Package.Name != "" && !packageNamesEqual(osvEcosystem, entry.Package.Name, name) {
			continue
		}
		result = append(result, entry)
	}
	return result
}

func packageNamesEqual(osvEcosystem, left, right string) bool {
	if strings.EqualFold(osvEcosystem, "NuGet") {
		return strings.EqualFold(left, right)
	}
	return left == right
}

func advisoryAffects(advisory Advisory, modulePath, version string) bool {
	return advisoryAffectsEcosystem(model.EcosystemGo, advisory, modulePath, version)
}

func advisoryAffectsEcosystem(ecosystem model.Ecosystem, advisory Advisory, modulePath, version string) bool {
	for _, affected := range advisory.Affected {
		if affected.Package.Name != "" && affected.Package.Name != modulePath {
			continue
		}
		for _, candidate := range affected.Versions {
			if versionsEqual(ecosystem, candidate, version) {
				return true
			}
		}
		for _, affectedRange := range affected.Ranges {
			if rangeAffectsEcosystem(ecosystem, affectedRange, version) {
				return true
			}
		}
	}
	return false
}

func rangeAffects(affectedRange Range, version string) bool {
	return rangeAffectsEcosystem(model.EcosystemGo, affectedRange, version)
}

func rangeAffectsEcosystem(ecosystem model.Ecosystem, affectedRange Range, version string) bool {
	if affectedRange.Type != "SEMVER" && affectedRange.Type != "ECOSYSTEM" {
		return false
	}
	affected := false
	for _, event := range affectedRange.Events {
		if introduced, ok := event["introduced"]; ok {
			if introduced == "0" || release.Compare(ecosystem, version, introduced) >= 0 {
				affected = true
			}
		}
		if fixed, ok := event["fixed"]; ok {
			if release.Compare(ecosystem, version, fixed) >= 0 {
				affected = false
			}
		}
		if last, ok := event["last_affected"]; ok {
			comparison := release.Compare(ecosystem, version, last)
			if comparison <= 0 {
				affected = true
			} else {
				affected = false
			}
		}
		if limit, ok := event["limit"]; ok {
			if release.Compare(ecosystem, version, limit) >= 0 {
				affected = false
			}
		}
	}
	return affected
}

func versionsEqual(ecosystem model.Ecosystem, left, right string) bool {
	if ecosystem == "" || ecosystem == model.EcosystemGo {
		return normalizeVersion(left) == normalizeVersion(right)
	}
	if release.Compare(ecosystem, left, right) == 0 {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(left), strings.TrimSpace(right))
}

func advisoryToFinding(advisory Advisory, ecosystem model.Ecosystem, modulePath string) model.Finding {
	finding := model.Finding{
		ID:           advisory.ID,
		Module:       modulePath,
		Aliases:      append([]string(nil), advisory.Aliases...),
		Summary:      advisory.Summary,
		Details:      advisory.Details,
		Modified:     advisory.Modified,
		Reachability: model.ReachabilityUnknown,
	}
	for _, severity := range advisory.Severity {
		finding.CVSS = append(finding.CVSS, severity.Score)
	}
	if severity, ok := advisory.DatabaseSpecific["severity"].(string); ok {
		finding.Severity = strings.ToLower(severity)
	}
	if finding.Severity == "moderate" {
		finding.Severity = "medium"
	}
	for _, reference := range advisory.References {
		finding.References = append(finding.References, model.Reference{Type: reference.Type, URL: reference.URL})
	}
	for _, affected := range advisory.Affected {
		for _, affectedRange := range affected.Ranges {
			for _, event := range affectedRange.Events {
				if fixed, ok := event["fixed"]; ok {
					if ecosystem == "" || ecosystem == model.EcosystemGo {
						fixed = normalizeVersion(fixed)
					}
					finding.FixedVersions = append(finding.FixedVersions, fixed)
				}
			}
		}
		for _, imported := range affected.EcosystemSpecific.Imports {
			if imported.Path != "" {
				finding.AffectedPackages = appendUnique(finding.AffectedPackages, imported.Path)
			}
			for _, symbol := range imported.Symbols {
				receiver := ""
				name := symbol
				if index := strings.IndexByte(symbol, '.'); index > 0 {
					receiver = symbol[:index]
					name = symbol[index+1:]
				}
				finding.AffectedSymbols = append(finding.AffectedSymbols, model.SymbolRef{
					Package:  imported.Path,
					Receiver: receiver,
					Name:     name,
					Kind:     model.SymbolUnknown,
				})
			}
		}
	}
	finding.FixedVersions = uniqueSorted(finding.FixedVersions)
	finding.AffectedPackages = uniqueSorted(finding.AffectedPackages)
	finding.AffectedSymbols = dedupeSymbols(finding.AffectedSymbols)
	return finding
}

func dedupeFindings(findings []model.Finding) []model.Finding {
	groups := make([]model.Finding, 0, len(findings))
	aliasToGroup := make(map[string]int)
	for _, finding := range findings {
		aliases := append([]string{finding.ID}, finding.Aliases...)
		groupIndex := -1
		for _, alias := range aliases {
			if index, ok := aliasToGroup[alias]; ok {
				groupIndex = index
				break
			}
		}
		if groupIndex < 0 {
			groupIndex = len(groups)
			groups = append(groups, finding)
		} else {
			groups[groupIndex] = mergeFinding(groups[groupIndex], finding)
		}
		for _, alias := range aliases {
			aliasToGroup[alias] = groupIndex
		}
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].ID < groups[j].ID })
	return groups
}

func mergeFinding(left, right model.Finding) model.Finding {
	left.Aliases = uniqueSorted(append(append([]string{}, left.Aliases...), append([]string{right.ID}, right.Aliases...)...))
	left.FixedVersions = uniqueSorted(append(left.FixedVersions, right.FixedVersions...))
	left.AffectedPackages = uniqueSorted(append(left.AffectedPackages, right.AffectedPackages...))
	left.AffectedSymbols = dedupeSymbols(append(left.AffectedSymbols, right.AffectedSymbols...))
	left.CVSS = uniqueSorted(append(left.CVSS, right.CVSS...))
	left.References = append(left.References, right.References...)
	if severityRank(right.Severity) > severityRank(left.Severity) {
		left.Severity = right.Severity
	}
	if left.Summary == "" {
		left.Summary = right.Summary
	}
	return left
}

func severityRank(severity string) int {
	switch strings.ToLower(severity) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium", "moderate":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

func normalizeVersion(version string) string {
	version = strings.TrimSpace(version)
	if semver.IsValid(version) {
		return version
	}
	if semver.IsValid("v" + version) {
		return "v" + version
	}
	return version
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}
	return append(values, value)
}

func uniqueSorted(values []string) []string {
	seen := make(map[string]bool)
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

func dedupeSymbols(values []model.SymbolRef) []model.SymbolRef {
	seen := make(map[string]bool)
	result := make([]model.SymbolRef, 0, len(values))
	for _, value := range values {
		if seen[value.Key()] {
			continue
		}
		seen[value.Key()] = true
		result = append(result, value)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Key() < result[j].Key() })
	return result
}
