// Package release selects upgrade candidates from published releases.
package release

import (
	"sort"
	"strings"

	"github.com/cookiengineer/patchmap/pkg/model"
)

// Options controls candidate selection.
type Options struct {
	IncludePrerelease bool
	SecurityOnly      bool
}

// Select returns the interesting newer releases for a component using Go
// version ordering.
func Select(current string, releases []model.Release, fixedVersions []string, opts Options) []model.Release {
	return SelectWith(SchemeFor(model.EcosystemGo), current, releases, fixedVersions, opts)
}

// SelectWith returns the interesting newer releases for a component.
//
// The result contains at most one patch candidate, one minor candidate, one
// major candidate, and the minimal release that satisfies each known fixed
// version. Candidates are ordered ascending.
func SelectWith(scheme Scheme, current string, releases []model.Release, fixedVersions []string, opts Options) []model.Release {
	if !scheme.Valid(current) {
		return nil
	}
	stable := make([]model.Release, 0, len(releases))
	for _, candidate := range releases {
		if candidate.Retracted || candidate.Pseudo || !scheme.Valid(candidate.Version) {
			continue
		}
		if (candidate.Prerelease || scheme.Prerelease(candidate.Version)) && !opts.IncludePrerelease {
			continue
		}
		if scheme.Compare(candidate.Version, current) <= 0 {
			continue
		}
		stable = append(stable, candidate)
	}
	sort.Slice(stable, func(i, j int) bool {
		return scheme.Compare(stable[i].Version, stable[j].Version) < 0
	})
	if len(stable) == 0 {
		return nil
	}

	fixed := normalizeVersions(scheme, fixedVersions)
	if opts.SecurityOnly {
		selected := make([]model.Release, 0)
		for _, fixedVersion := range fixed {
			if candidate, ok := firstAtLeast(scheme, stable, fixedVersion); ok {
				selected = append(selected, candidate)
			}
		}
		return dedupeAndSort(scheme, selected)
	}

	selected := make([]model.Release, 0)
	if candidate, ok := latestMatching(stable, func(release model.Release) bool {
		return scheme.MajorMinor(release.Version) == scheme.MajorMinor(current)
	}); ok {
		selected = append(selected, candidate)
	}
	if candidate, ok := latestMatching(stable, func(release model.Release) bool {
		return scheme.Major(release.Version) == scheme.Major(current)
	}); ok {
		selected = append(selected, candidate)
	}
	selected = append(selected, stable[len(stable)-1])
	for _, fixedVersion := range fixed {
		if candidate, ok := firstAtLeast(scheme, stable, fixedVersion); ok {
			selected = append(selected, candidate)
		}
	}
	return dedupeAndSort(scheme, selected)
}

// Latest returns the latest release using Go ordering.
func Latest(releases []model.Release) (model.Release, bool) {
	return LatestWith(SchemeFor(model.EcosystemGo), releases)
}

// LatestWith returns the latest release, ignoring retracted and pseudo versions.
func LatestWith(scheme Scheme, releases []model.Release) (model.Release, bool) {
	var latest model.Release
	found := false
	for _, candidate := range releases {
		if candidate.Retracted || candidate.Pseudo || candidate.Prerelease || !scheme.Valid(candidate.Version) {
			continue
		}
		if !found || scheme.Compare(candidate.Version, latest.Version) > 0 {
			latest = candidate
			found = true
		}
	}
	return latest, found
}

// DeltaBetween describes the semantic distance between two Go versions.
func DeltaBetween(current, candidate string) model.Delta {
	return DeltaBetweenWith(SchemeFor(model.EcosystemGo), current, candidate)
}

// DeltaBetweenWith describes the semantic distance between two versions.
func DeltaBetweenWith(scheme Scheme, current, candidate string) model.Delta {
	if !scheme.Valid(current) || !scheme.Valid(candidate) {
		return model.Delta{Kind: model.DeltaUnknown}
	}
	comparison := scheme.Compare(candidate, current)
	if comparison == 0 {
		return model.Delta{Kind: model.DeltaPatch}
	}
	if scheme.Prerelease(candidate) && !scheme.Prerelease(current) {
		return model.Delta{Kind: model.DeltaPrerelease}
	}
	if comparison < 0 {
		return model.Delta{Kind: model.DeltaDowngrade}
	}
	if scheme.Major(candidate) != scheme.Major(current) {
		return model.Delta{Kind: model.DeltaMajor}
	}
	if scheme.MajorMinor(candidate) != scheme.MajorMinor(current) {
		return model.Delta{Kind: model.DeltaMinor}
	}
	return model.Delta{Kind: model.DeltaPatch}
}

// FirstFixed returns the smallest Go release that satisfies all fixed versions.
func FirstFixed(current string, releases []model.Release, fixedVersions []string) (model.Release, bool) {
	return FirstFixedWith(SchemeFor(model.EcosystemGo), current, releases, fixedVersions)
}

// FirstFixedWith returns the smallest release that satisfies all fixed versions.
func FirstFixedWith(scheme Scheme, current string, releases []model.Release, fixedVersions []string) (model.Release, bool) {
	fixed := normalizeVersions(scheme, fixedVersions)
	if len(fixed) == 0 {
		return model.Release{}, false
	}
	required := fixed[0]
	for _, version := range fixed[1:] {
		if scheme.Compare(version, required) > 0 {
			required = version
		}
	}
	if scheme.Compare(required, current) <= 0 {
		return model.Release{}, false
	}
	stable := make([]model.Release, 0, len(releases))
	for _, candidate := range releases {
		if candidate.Retracted || candidate.Pseudo || !scheme.Valid(candidate.Version) {
			continue
		}
		if scheme.Compare(candidate.Version, current) <= 0 {
			continue
		}
		stable = append(stable, candidate)
	}
	sort.Slice(stable, func(i, j int) bool {
		return scheme.Compare(stable[i].Version, stable[j].Version) < 0
	})
	return firstAtLeast(scheme, stable, required)
}

func normalizeVersions(scheme Scheme, versions []string) []string {
	result := make([]string, 0)
	seen := make(map[string]bool)
	for _, version := range versions {
		version = strings.TrimSpace(version)
		if version == "" || !scheme.Valid(version) {
			continue
		}
		if seen[version] {
			continue
		}
		seen[version] = true
		result = append(result, version)
	}
	sort.Slice(result, func(i, j int) bool {
		return scheme.Compare(result[i], result[j]) < 0
	})
	return result
}

func latestMatching(releases []model.Release, match func(model.Release) bool) (model.Release, bool) {
	for index := len(releases) - 1; index >= 0; index-- {
		if match(releases[index]) {
			return releases[index], true
		}
	}
	return model.Release{}, false
}

func firstAtLeast(scheme Scheme, releases []model.Release, version string) (model.Release, bool) {
	for _, candidate := range releases {
		if scheme.Compare(candidate.Version, version) >= 0 {
			return candidate, true
		}
	}
	return model.Release{}, false
}

func dedupeAndSort(scheme Scheme, releases []model.Release) []model.Release {
	byVersion := make(map[string]model.Release)
	for _, candidate := range releases {
		byVersion[candidate.Version] = candidate
	}
	result := make([]model.Release, 0, len(byVersion))
	for _, candidate := range byVersion {
		result = append(result, candidate)
	}
	sort.Slice(result, func(i, j int) bool {
		return scheme.Compare(result[i].Version, result[j].Version) < 0
	})
	return result
}
