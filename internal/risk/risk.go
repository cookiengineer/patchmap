// Package risk turns API diffs, usage, and vulnerability data into verdicts.
package risk

import (
	"fmt"
	"sort"
	"strings"

	"github.com/cookiengineer/patchmap/pkg/model"
)

// Input contains everything needed to evaluate one candidate.
type Input struct {
	Component         model.Component
	Current           model.Release
	Candidate         model.Release
	Delta             model.Delta
	Diff              *model.APIDiff
	Usage             *model.UsageIndex
	CurrentFindings   []model.Finding
	CandidateFindings []model.Finding
	Verified          bool
}

// Evaluate produces a recommendation and reasons for one candidate.
func Evaluate(input Input) model.Recommendation {
	recommendation := model.Recommendation{
		Component:  input.Component,
		Current:    input.Current,
		Candidate:  input.Candidate,
		Delta:      input.Delta,
		Diff:       input.Diff,
		Confidence: model.ConfidenceLow,
	}

	currentFindings := AnnotateFindings(input.CurrentFindings, input.Usage)
	candidateFindings := AnnotateFindings(input.CandidateFindings, input.Usage)

	breakingUsed := false
	bodyUsed := false
	usedChanges := make([]model.SymbolChange, 0)

	if input.Diff != nil {
		for _, pkg := range input.Diff.Packages {
			for _, change := range pkg.Changes {
				locations := usedLocations(input.Usage, change.Ref.Key())
				locations = append(locations, implementationUses(input.Usage, change.Ref.Key())...)
				unkeyedLocations := unkeyedUses(input.Usage, change.Ref.Key())
				fieldAddition := hasAddedField(change.Details)
				changeBreaking := change.Breaking || (fieldAddition && len(unkeyedLocations) > 0)
				locations = append(locations, unkeyedLocations...)
				used := len(locations) > 0
				if used {
					usedChanges = append(usedChanges, change)
				}
				if fieldAddition && len(unkeyedLocations) > 0 {
					recommendation.Reasons = append(recommendation.Reasons, model.Reason{
						Code:      "unkeyed-literal-field-added",
						Message:   fmt.Sprintf("%s gained a field and is used in an unkeyed composite literal", change.Ref.Key()),
						Symbol:    &change.Ref,
						Locations: unkeyedLocations,
					})
				}
				switch {
				case changeBreaking && used:
					breakingUsed = true
					recommendation.Reasons = append(recommendation.Reasons, model.Reason{
						Code:      "breaking-change-used",
						Message:   fmt.Sprintf("%s changed and is used by the repository", change.Ref.Key()),
						Symbol:    &change.Ref,
						Locations: locations,
					})
				case change.Breaking && !used:
					recommendation.Reasons = append(recommendation.Reasons, model.Reason{
						Code:    "breaking-change-unused",
						Message: fmt.Sprintf("%s changed but is not used by the repository", change.Ref.Key()),
						Symbol:  &change.Ref,
					})
				case change.BodyChanged && used:
					bodyUsed = true
					recommendation.Reasons = append(recommendation.Reasons, model.Reason{
						Code:      "implementation-change-used",
						Message:   fmt.Sprintf("%s implementation changed; compile compatibility is unaffected", change.Ref.Key()),
						Symbol:    &change.Ref,
						Locations: locations,
					})
				}
			}
		}
	}
	recommendation.Impact = usedChanges

	fixed, remaining := splitFindings(currentFindings, candidateFindings)
	recommendation.Fixed = fixed
	recommendation.Remaining = remaining

	for _, finding := range currentFindings {
		if finding.Reachability == model.ReachabilityUsed {
			recommendation.Reasons = append(recommendation.Reasons, model.Reason{
				Code:      "vulnerability-reachable",
				Message:   fmt.Sprintf("%s affects a symbol used by the repository", finding.ID),
				Locations: finding.Locations,
			})
		}
	}
	for _, finding := range fixed {
		recommendation.Reasons = append(recommendation.Reasons, model.Reason{
			Code:    "vulnerability-fixed",
			Message: fmt.Sprintf("%s is fixed by %s", finding.ID, input.Candidate.Version),
		})
	}
	for _, finding := range remaining {
		recommendation.Reasons = append(recommendation.Reasons, model.Reason{
			Code:    "vulnerability-remaining",
			Message: fmt.Sprintf("%s still affects %s", finding.ID, input.Candidate.Version),
		})
	}

	switch {
	case input.Diff == nil:
		recommendation.Verdict = model.VerdictUnknown
		recommendation.Confidence = model.ConfidenceLow
		recommendation.Reasons = append(recommendation.Reasons, model.Reason{
			Code:    "no-api-diff",
			Message: "the candidate API could not be compared",
		})
	case breakingUsed:
		recommendation.Verdict = model.VerdictIncompatible
		recommendation.Confidence = confidence(input)
	case bodyUsed:
		recommendation.Verdict = model.VerdictCompatibleWithCaveat
		recommendation.Confidence = confidence(input)
	case input.Usage == nil:
		recommendation.Verdict = model.VerdictCompatibleWithCaveat
		recommendation.Confidence = model.ConfidenceLow
		recommendation.Reasons = append(recommendation.Reasons, model.Reason{
			Code:    "usage-unknown",
			Message: "repository usage was not analysed; compatibility is conservative",
		})
	default:
		recommendation.Verdict = model.VerdictCompatible
		recommendation.Confidence = confidence(input)
	}
	if len(remaining) > 0 && recommendation.Verdict == model.VerdictCompatible {
		recommendation.Verdict = model.VerdictCompatibleWithCaveat
	}
	if !input.Verified && recommendation.Verdict == model.VerdictCompatible {
		recommendation.Verdict = model.VerdictCompatibleWithCaveat
		recommendation.Reasons = append(recommendation.Reasons, model.Reason{
			Code:    "source-unverified",
			Message: "the source archive checksum could not be verified",
		})
	}
	recommendation.Summary = summary(recommendation)
	return recommendation
}

// AnnotateFindings fills in reachability based on the usage index.
func AnnotateFindings(findings []model.Finding, usage *model.UsageIndex) []model.Finding {
	if len(findings) == 0 {
		return nil
	}
	imported := make(map[string]bool)
	if usage != nil {
		for _, imports := range usage.Packages {
			for _, path := range imports {
				imported[path] = true
			}
		}
	}
	result := make([]model.Finding, 0, len(findings))
	for _, finding := range findings {
		copy := finding
		copy.Reachability = model.ReachabilityUnknown
		if usage != nil {
			used := false
			for _, symbol := range finding.AffectedSymbols {
				refs := usage.Symbols[symbol.Key()]
				if len(refs) > 0 {
					used = true
					copy.Locations = append(copy.Locations, refs...)
				}
			}
			copy.Locations = dedupeUsageRefs(copy.Locations)
			switch {
			case used:
				copy.Reachability = model.ReachabilityUsed
			case anyImported(finding.AffectedPackages, imported):
				copy.Reachability = model.ReachabilityImported
			case finding.Module != "" && moduleImported(finding.Module, imported):
				copy.Reachability = model.ReachabilityImported
			case len(finding.AffectedPackages) > 0 || finding.Module != "":
				copy.Reachability = model.ReachabilityNotImported
			}
		}
		result = append(result, copy)
	}
	return result
}

func dedupeUsageRefs(refs []model.UsageRef) []model.UsageRef {
	seen := make(map[string]bool)
	result := make([]model.UsageRef, 0, len(refs))
	for _, ref := range refs {
		key := ref.Symbol.Key() + ":" + ref.File + ":" + fmt.Sprint(ref.Line) + ":" + fmt.Sprint(ref.Column)
		if seen[key] {
			continue
		}
		seen[key] = true
		result = append(result, ref)
	}
	sort.Slice(result, func(i, j int) bool {
		if result[i].File == result[j].File {
			return result[i].Line < result[j].Line
		}
		return result[i].File < result[j].File
	})
	return result
}

func anyImported(packages []string, imported map[string]bool) bool {
	for _, path := range packages {
		if imported[path] {
			return true
		}
	}
	return false
}

func moduleImported(modulePath string, imported map[string]bool) bool {
	for path := range imported {
		if path == modulePath || strings.HasPrefix(path, modulePath+"/") {
			return true
		}
	}
	return false
}

func usedLocations(usage *model.UsageIndex, key string) []model.UsageRef {
	if usage == nil {
		return nil
	}
	return usage.Symbols[key]
}

func implementationUses(usage *model.UsageIndex, key string) []model.UsageRef {
	if usage == nil {
		return nil
	}
	return usage.Implementations[key]
}

func unkeyedUses(usage *model.UsageIndex, key string) []model.UsageRef {
	if usage == nil {
		return nil
	}
	return usage.UnkeyedLiterals[key]
}

func hasAddedField(details []string) bool {
	for _, detail := range details {
		if strings.HasPrefix(detail, "field ") && strings.Contains(detail, " added") {
			return true
		}
	}
	return false
}

func splitFindings(current, candidate []model.Finding) ([]model.Finding, []model.Finding) {
	fixed := make([]model.Finding, 0)
	remaining := make([]model.Finding, 0)
	for _, finding := range current {
		if matchingFinding(candidate, finding) == nil {
			fixed = append(fixed, finding)
		} else {
			remaining = append(remaining, finding)
		}
	}
	sort.Slice(fixed, func(i, j int) bool { return fixed[i].ID < fixed[j].ID })
	sort.Slice(remaining, func(i, j int) bool { return remaining[i].ID < remaining[j].ID })
	return fixed, remaining
}

func matchingFinding(findings []model.Finding, target model.Finding) *model.Finding {
	for index := range findings {
		if sameFinding(findings[index], target) {
			return &findings[index]
		}
	}
	return nil
}

func sameFinding(left, right model.Finding) bool {
	if left.ID == right.ID {
		return true
	}
	aliases := make(map[string]bool)
	for _, alias := range left.Aliases {
		aliases[alias] = true
	}
	if aliases[right.ID] {
		return true
	}
	for _, alias := range right.Aliases {
		if aliases[alias] {
			return true
		}
	}
	return false
}

func confidence(input Input) model.Confidence {
	if input.Usage == nil {
		return model.ConfidenceLow
	}
	if !input.Verified || len(input.Usage.LoadErrors) > 0 {
		return model.ConfidenceMedium
	}
	return model.ConfidenceHigh
}

func summary(recommendation model.Recommendation) string {
	parts := make([]string, 0)
	if recommendation.Diff != nil {
		parts = append(parts, fmt.Sprintf("%d breaking, %d added, %d removed, %d body changes",
			recommendation.Diff.Summary.Breaking,
			recommendation.Diff.Summary.Added,
			recommendation.Diff.Summary.Removed,
			recommendation.Diff.Summary.BodyChanged))
	}
	if len(recommendation.Fixed) > 0 {
		parts = append(parts, fmt.Sprintf("%d vulnerabilities fixed", len(recommendation.Fixed)))
	}
	if len(recommendation.Remaining) > 0 {
		parts = append(parts, fmt.Sprintf("%d vulnerabilities remain", len(recommendation.Remaining)))
	}
	return strings.Join(parts, "; ")
}
