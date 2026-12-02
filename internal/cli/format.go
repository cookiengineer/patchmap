package cli

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/cookiengineer/patchmap/pkg/model"
)

func printDiffText(writer io.Writer, apiDiff *model.APIDiff) {
	fmt.Fprintf(writer, "%s %s -> %s\n", apiDiff.Module, apiDiff.From, apiDiff.To)
	fmt.Fprintf(writer, "summary: %d packages, %d breaking, %d added, %d removed, %d body changes\n\n",
		apiDiff.Summary.Packages,
		apiDiff.Summary.Breaking,
		apiDiff.Summary.Added,
		apiDiff.Summary.Removed,
		apiDiff.Summary.BodyChanged)
	for _, pkg := range apiDiff.Packages {
		fmt.Fprintf(writer, "%s\n", pkg.Package)
		for _, change := range pkg.Changes {
			marker := " "
			if change.Breaking {
				marker = "!"
			}
			fmt.Fprintf(writer, "  %s %-13s %s\n", marker, change.Kind, change.Ref.Key())
			for _, detail := range change.Details {
				fmt.Fprintf(writer, "      %s\n", detail)
			}
		}
	}
}

func printDiffMarkdown(writer io.Writer, apiDiff *model.APIDiff) {
	fmt.Fprintf(writer, "# API diff: %s %s -> %s\n\n", apiDiff.Module, apiDiff.From, apiDiff.To)
	fmt.Fprintf(writer, "| Packages | Breaking | Added | Removed | Body changes |\n")
	fmt.Fprintf(writer, "| ---: | ---: | ---: | ---: | ---: |\n")
	fmt.Fprintf(writer, "| %d | %d | %d | %d | %d |\n\n",
		apiDiff.Summary.Packages,
		apiDiff.Summary.Breaking,
		apiDiff.Summary.Added,
		apiDiff.Summary.Removed,
		apiDiff.Summary.BodyChanged)
	for _, pkg := range apiDiff.Packages {
		fmt.Fprintf(writer, "## %s\n\n", pkg.Package)
		for _, change := range pkg.Changes {
			flag := ""
			if change.Breaking {
				flag = " **breaking**"
			}
			fmt.Fprintf(writer, "- `%s` %s%s\n", change.Ref.Key(), change.Kind, flag)
			for _, detail := range change.Details {
				fmt.Fprintf(writer, "  - %s\n", detail)
			}
		}
		fmt.Fprintln(writer)
	}
}

func printReportText(writer io.Writer, report *model.Report) {
	if report.SBOM != nil {
		fmt.Fprintf(writer, "SBOM: %d components", len(report.SBOM.Components))
		if report.SBOM.Main != nil {
			fmt.Fprintf(writer, " (main: %s)", report.SBOM.Main.Module)
		}
		fmt.Fprintln(writer)
	}
	fmt.Fprintf(writer, "Vulnerabilities affecting current versions: %d\n\n", len(report.Findings))
	for _, finding := range report.Findings {
		fmt.Fprintf(writer, "- %s [%s] %s", finding.ID, finding.Reachability, finding.Summary)
		if len(finding.FixedVersions) > 0 {
			fmt.Fprintf(writer, " (fixed in %s)", strings.Join(finding.FixedVersions, ", "))
		}
		fmt.Fprintln(writer)
	}
	if len(report.Findings) > 0 {
		fmt.Fprintln(writer)
	}

	for _, component := range report.Components {
		fmt.Fprintf(writer, "%s %s", component.Component.Module, component.Component.Version)
		if component.Latest.Version != "" {
			fmt.Fprintf(writer, " (latest %s)", component.Latest.Version)
		}
		fmt.Fprintln(writer)
		if len(component.Recommendations) == 0 {
			fmt.Fprintln(writer, "  no upgrade candidates")
			fmt.Fprintln(writer)
			continue
		}
		for _, recommendation := range component.Recommendations {
			fmt.Fprintf(writer, "  -> %s  %s  delta=%s  confidence=%s\n",
				recommendation.Candidate.Version,
				recommendation.Verdict,
				recommendation.Delta.Kind,
				recommendation.Confidence)
			if recommendation.Summary != "" {
				fmt.Fprintf(writer, "     %s\n", recommendation.Summary)
			}
			for _, reason := range recommendation.Reasons {
				fmt.Fprintf(writer, "     - %s\n", reason.Message)
				for _, location := range reason.Locations {
					fmt.Fprintf(writer, "       at %s:%d (%s)\n", location.File, location.Line, location.Function)
				}
			}
		}
		fmt.Fprintln(writer)
	}
}

func printReportMarkdown(writer io.Writer, report *model.Report) {
	fmt.Fprintln(writer, "# patchmap report")
	fmt.Fprintln(writer)
	if report.SBOM != nil && report.SBOM.Main != nil {
		fmt.Fprintf(writer, "Repository: `%s`\n\n", report.SBOM.Main.Module)
	}
	if len(report.Findings) > 0 {
		fmt.Fprintln(writer, "## Current vulnerabilities")
		fmt.Fprintln(writer)
		fmt.Fprintln(writer, "| ID | Reachability | Summary | Fixed in |")
		fmt.Fprintln(writer, "| --- | --- | --- | --- |")
		for _, finding := range report.Findings {
			fmt.Fprintf(writer, "| %s | %s | %s | %s |\n",
				finding.ID,
				finding.Reachability,
				escapeMarkdown(finding.Summary),
				strings.Join(finding.FixedVersions, ", "))
		}
		fmt.Fprintln(writer)
	}

	for _, component := range report.Components {
		fmt.Fprintf(writer, "## %s `%s`\n\n", component.Component.Module, component.Component.Version)
		if len(component.Recommendations) == 0 {
			fmt.Fprintln(writer, "No upgrade candidates.")
			fmt.Fprintln(writer)
			continue
		}
		fmt.Fprintln(writer, "| Candidate | Delta | Verdict | Confidence | Summary |")
		fmt.Fprintln(writer, "| --- | --- | --- | --- | --- |")
		for _, recommendation := range component.Recommendations {
			fmt.Fprintf(writer, "| `%s` | %s | %s | %s | %s |\n",
				recommendation.Candidate.Version,
				recommendation.Delta.Kind,
				recommendation.Verdict,
				recommendation.Confidence,
				escapeMarkdown(recommendation.Summary))
		}
		fmt.Fprintln(writer)
		for _, recommendation := range component.Recommendations {
			fmt.Fprintf(writer, "### %s\n\n", recommendation.Candidate.Version)
			for _, reason := range recommendation.Reasons {
				fmt.Fprintf(writer, "- %s\n", reason.Message)
				for _, location := range reason.Locations {
					fmt.Fprintf(writer, "  - `%s:%d` %s\n", location.File, location.Line, location.Function)
				}
			}
			fmt.Fprintln(writer)
		}
	}
}

func escapeMarkdown(value string) string {
	value = strings.ReplaceAll(value, "|", "\\|")
	value = strings.ReplaceAll(value, "\n", " ")
	return value
}

func SortFindings(findings []model.Finding) {
	sort.Slice(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })
}
