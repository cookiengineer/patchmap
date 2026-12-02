// Package release selects upgrade candidates from published releases.
package release

import (
	"sort"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/cookiengineer/patchmap/pkg/model"
)

// Options controls candidate selection.
type Options struct {
	IncludePrerelease bool
	SecurityOnly      bool
}

// Select returns the interesting newer releases for a component.
//
// The result contains at most one patch candidate, one minor candidate, one
// major candidate, and the minimal release that satisfies each known fixed
// version. Candidates are ordered ascending.
func Select(current string, releases []model.Release, fixedVersions []string, opts Options) []model.Release {
	if !semver.IsValid(current) {
		return nil
	}
	stable := make([]model.Release, 0, len(releases))
	for _, candidate := range releases {
		if candidate.Retracted || candidate.Pseudo || !semver.IsValid(candidate.Version) {
			continue
		}
		if candidate.Prerelease && !opts.IncludePrerelease {
			continue
		}
		if semver.Compare(candidate.Version, current) <= 0 {
			continue
		}
		stable = append(stable, candidate)
	}
	sort.Slice(stable, func(i, j int) bool {
		return semver.Compare(stable[i].Version, stable[j].Version) < 0
	})
	if len(stable) == 0 {
		return nil
	}

	fixed := normalizeVersions(fixedVersions)
	if opts.SecurityOnly {
		selected := make([]model.Release, 0)
		for _, fixedVersion := range fixed {
			if candidate, ok := firstAtLeast(stable, fixedVersion); ok {
				selected = append(selected, candidate)
			}
		}
		return dedupeAndSort(selected)
	}

	selected := make([]model.Release, 0)
	if candidate, ok := latestMatching(stable, func(release model.Release) bool {
		return semver.MajorMinor(release.Version) == semver.MajorMinor(current)
	}); ok {
		selected = append(selected, candidate)
	}
	if candidate, ok := latestMatching(stable, func(release model.Release) bool {
		return semver.Major(release.Version) == semver.Major(current)
	}); ok {
		selected = append(selected, candidate)
	}
	selected = append(selected, stable[len(stable)-1])
	for _, fixedVersion := range fixed {
		if candidate, ok := firstAtLeast(stable, fixedVersion); ok {
			selected = append(selected, candidate)
		}
	}
	return dedupeAndSort(selected)
}

// Latest returns the latest release, ignoring retracted and pseudo versions.
func Latest(releases []model.Release) (model.Release, bool) {
	var latest model.Release
	found := false
	for _, candidate := range releases {
		if candidate.Retracted || candidate.Pseudo || candidate.Prerelease || !semver.IsValid(candidate.Version) {
			continue
		}
		if !found || semver.Compare(candidate.Version, latest.Version) > 0 {
			latest = candidate
			found = true
		}
	}
	return latest, found
}

// DeltaBetween describes the semantic distance between two versions.
func DeltaBetween(current, candidate string) model.Delta {
	if !semver.IsValid(current) || !semver.IsValid(candidate) {
		return model.Delta{Kind: model.DeltaUnknown}
	}
	comparison := semver.Compare(candidate, current)
	if comparison == 0 {
		return model.Delta{Kind: model.DeltaPatch}
	}
	if semver.Prerelease(candidate) != "" && semver.Prerelease(current) == "" {
		return model.Delta{Kind: model.DeltaPrerelease}
	}
	if comparison < 0 {
		return model.Delta{Kind: model.DeltaDowngrade}
	}
	if semver.Major(candidate) != semver.Major(current) {
		return model.Delta{Kind: model.DeltaMajor}
	}
	if semver.MajorMinor(candidate) != semver.MajorMinor(current) {
		return model.Delta{Kind: model.DeltaMinor}
	}
	return model.Delta{Kind: model.DeltaPatch}
}

// FirstFixed returns the smallest release that satisfies all fixed versions.
func FirstFixed(current string, releases []model.Release, fixedVersions []string) (model.Release, bool) {
	fixed := normalizeVersions(fixedVersions)
	if len(fixed) == 0 {
		return model.Release{}, false
	}
	required := fixed[0]
	for _, version := range fixed[1:] {
		if semver.Compare(version, required) > 0 {
			required = version
		}
	}
	if semver.Compare(required, current) <= 0 {
		return model.Release{}, false
	}
	stable := make([]model.Release, 0, len(releases))
	for _, candidate := range releases {
		if candidate.Retracted || candidate.Pseudo || !semver.IsValid(candidate.Version) {
			continue
		}
		if semver.Compare(candidate.Version, current) <= 0 {
			continue
		}
		stable = append(stable, candidate)
	}
	sort.Slice(stable, func(i, j int) bool {
		return semver.Compare(stable[i].Version, stable[j].Version) < 0
	})
	return firstAtLeast(stable, required)
}

func normalizeVersions(versions []string) []string {
	result := make([]string, 0, len(versions))
	seen := make(map[string]bool)
	for _, version := range versions {
		version = strings.TrimSpace(version)
		if version == "" {
			continue
		}
		if !semver.IsValid(version) {
			if semver.IsValid("v" + version) {
				version = "v" + version
			} else {
				continue
			}
		}
		if seen[version] {
			continue
		}
		seen[version] = true
		result = append(result, version)
	}
	sort.Slice(result, func(i, j int) bool { return semver.Compare(result[i], result[j]) < 0 })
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

func firstAtLeast(releases []model.Release, version string) (model.Release, bool) {
	for _, candidate := range releases {
		if semver.Compare(candidate.Version, version) >= 0 {
			return candidate, true
		}
	}
	return model.Release{}, false
}

func dedupeAndSort(releases []model.Release) []model.Release {
	byVersion := make(map[string]model.Release)
	for _, candidate := range releases {
		byVersion[candidate.Version] = candidate
	}
	result := make([]model.Release, 0, len(byVersion))
	for _, candidate := range byVersion {
		result = append(result, candidate)
	}
	sort.Slice(result, func(i, j int) bool {
		return semver.Compare(result[i].Version, result[j].Version) < 0
	})
	return result
}
