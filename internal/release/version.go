package release

import (
	"strconv"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/cookiengineer/patchmap/pkg/model"
)

// Scheme compares and classifies package versions for one ecosystem.
type Scheme interface {
	Valid(version string) bool
	Compare(a, b string) int
	Prerelease(version string) bool
	Major(version string) string
	MajorMinor(version string) string
}

// SchemeFor returns the version scheme for an ecosystem. Ecosystems with an
// unsupported native ordering fall back to a deterministic numeric/segment
// comparison so candidate selection still works for common versions.
func SchemeFor(ecosystem model.Ecosystem) Scheme {
	switch ecosystem {
	case model.EcosystemGo:
		return goScheme{}
	case model.EcosystemNPM, model.EcosystemCargo, model.EcosystemComposer:
		return semverScheme{}
	case model.EcosystemNuGet:
		return nugetScheme{}
	case model.EcosystemRubyGems:
		return rubyScheme{}
	default:
		return segmentScheme{}
	}
}

// Compare compares two versions in an ecosystem.
func Compare(ecosystem model.Ecosystem, a, b string) int {
	return SchemeFor(ecosystem).Compare(a, b)
}

// Valid reports whether a version is valid in an ecosystem.
func Valid(ecosystem model.Ecosystem, version string) bool {
	return SchemeFor(ecosystem).Valid(version)
}

// Prerelease reports whether a version is a prerelease in an ecosystem.
func Prerelease(ecosystem model.Ecosystem, version string) bool {
	return SchemeFor(ecosystem).Prerelease(version)
}

type goScheme struct{}

func (goScheme) Valid(version string) bool { return semver.IsValid(normalizeGo(version)) }
func (goScheme) Compare(a, b string) int   { return semver.Compare(normalizeGo(a), normalizeGo(b)) }
func (goScheme) Prerelease(version string) bool {
	return semver.Prerelease(normalizeGo(version)) != ""
}
func (goScheme) Major(version string) string {
	version = normalizeGo(version)
	if !semver.IsValid(version) {
		return ""
	}
	return semver.Major(version)
}
func (goScheme) MajorMinor(version string) string {
	version = normalizeGo(version)
	if !semver.IsValid(version) {
		return ""
	}
	return semver.MajorMinor(version)
}

func normalizeGo(version string) string {
	version = strings.TrimSpace(version)
	if semver.IsValid(version) {
		return version
	}
	if semver.IsValid("v" + version) {
		return "v" + version
	}
	return version
}

type semverScheme struct{}

func (semverScheme) Valid(version string) bool {
	_, ok := normalizeSemver(version)
	return ok
}

func (semverScheme) Compare(a, b string) int {
	left, leftOK := normalizeSemver(a)
	right, rightOK := normalizeSemver(b)
	if !leftOK || !rightOK {
		return compareSegments(a, b)
	}
	return semver.Compare(left, right)
}

func (semverScheme) Prerelease(version string) bool {
	normalized, ok := normalizeSemver(version)
	if !ok {
		return strings.ContainsAny(version, "-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
	}
	return semver.Prerelease(normalized) != ""
}

func (semverScheme) Major(version string) string {
	normalized, ok := normalizeSemver(version)
	if !ok {
		return firstNumericSegment(version)
	}
	return strings.TrimPrefix(semver.Major(normalized), "v")
}

func (semverScheme) MajorMinor(version string) string {
	normalized, ok := normalizeSemver(version)
	if !ok {
		return firstNumericSegments(version, 2)
	}
	return strings.TrimPrefix(semver.MajorMinor(normalized), "v")
}

type nugetScheme struct{}

func (nugetScheme) Valid(version string) bool {
	_, ok := normalizeNuGet(version)
	return ok
}

func (nugetScheme) Compare(a, b string) int {
	left, leftOK := normalizeNuGet(a)
	right, rightOK := normalizeNuGet(b)
	if !leftOK || !rightOK {
		return compareSegments(a, b)
	}
	leftCore, leftPre := splitPrerelease(left)
	rightCore, rightPre := splitPrerelease(right)
	leftParts := numericParts(leftCore)
	rightParts := numericParts(rightCore)
	for index := 0; index < 4; index++ {
		leftValue := numericPart(leftParts, index)
		rightValue := numericPart(rightParts, index)
		if leftValue < rightValue {
			return -1
		}
		if leftValue > rightValue {
			return 1
		}
	}
	if leftPre == rightPre {
		return 0
	}
	if leftPre == "" {
		return 1
	}
	if rightPre == "" {
		return -1
	}
	return compareSegments(leftPre, rightPre)
}

func (nugetScheme) Prerelease(version string) bool {
	normalized, ok := normalizeNuGet(version)
	if !ok {
		return strings.Contains(version, "-")
	}
	_, pre := splitPrerelease(normalized)
	return pre != ""
}

func (nugetScheme) Major(version string) string {
	parts := numericParts(firstCoreSegment(version))
	if len(parts) == 0 {
		return ""
	}
	return strconv.Itoa(parts[0])
}

func (nugetScheme) MajorMinor(version string) string {
	parts := numericParts(firstCoreSegment(version))
	if len(parts) == 0 {
		return ""
	}
	if len(parts) == 1 {
		return strconv.Itoa(parts[0])
	}
	return strconv.Itoa(parts[0]) + "." + strconv.Itoa(parts[1])
}

type rubyScheme struct{}

func (rubyScheme) Valid(version string) bool {
	version = strings.TrimSpace(version)
	if version == "" {
		return false
	}
	for _, r := range version {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '.' || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return version[0] >= '0' && version[0] <= '9'
}

func (rubyScheme) Compare(a, b string) int { return compareSegments(a, b) }

func (rubyScheme) Prerelease(version string) bool {
	for _, r := range version {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			return true
		}
	}
	return false
}

func (rubyScheme) Major(version string) string {
	return firstNumericSegment(version)
}

func (rubyScheme) MajorMinor(version string) string {
	return firstNumericSegments(version, 2)
}

type segmentScheme struct{}

func (segmentScheme) Valid(version string) bool {
	return strings.TrimSpace(version) != ""
}
func (segmentScheme) Compare(a, b string) int        { return compareSegments(a, b) }
func (segmentScheme) Prerelease(version string) bool { return rubyScheme{}.Prerelease(version) }
func (segmentScheme) Major(version string) string    { return firstNumericSegment(version) }
func (segmentScheme) MajorMinor(version string) string {
	return firstNumericSegments(version, 2)
}

// normalizeSemver returns a Go-semver-compatible version. npm, Cargo and
// Composer commonly omit the leading v and occasionally use two-part versions.
func normalizeSemver(version string) (string, bool) {
	version = strings.TrimSpace(version)
	if version == "" {
		return "", false
	}
	if semver.IsValid(version) {
		return version, true
	}
	trimmed := strings.TrimPrefix(version, "v")
	trimmed = strings.TrimPrefix(trimmed, "V")
	if trimmed == "" {
		return "", false
	}

	build := ""
	if index := strings.IndexByte(trimmed, '+'); index >= 0 {
		build = trimmed[index:]
		trimmed = trimmed[:index]
	}
	prerelease := ""
	if index := strings.IndexByte(trimmed, '-'); index >= 0 {
		prerelease = trimmed[index:]
		trimmed = trimmed[:index]
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) == 0 || len(parts) > 3 {
		return "", false
	}
	for _, part := range parts {
		if part == "" || !numeric(part) {
			return "", false
		}
	}
	for len(parts) < 3 {
		parts = append(parts, "0")
	}
	normalized := "v" + strings.Join(parts, ".") + prerelease + build
	if !semver.IsValid(normalized) {
		return "", false
	}
	return normalized, true
}

func normalizeNuGet(version string) (string, bool) {
	version = strings.TrimSpace(version)
	version = strings.TrimPrefix(strings.TrimPrefix(version, "v"), "V")
	if version == "" {
		return "", false
	}
	core, pre := splitPrerelease(version)
	parts := strings.Split(core, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return "", false
	}
	for _, part := range parts {
		if part == "" || !numeric(part) {
			return "", false
		}
	}
	for len(parts) < 4 {
		parts = append(parts, "0")
	}
	normalized := strings.Join(parts, ".")
	if pre != "" {
		normalized += "-" + pre
	}
	return normalized, true
}

func splitPrerelease(version string) (string, string) {
	if index := strings.IndexByte(version, '-'); index >= 0 {
		return version[:index], version[index+1:]
	}
	return version, ""
}

func firstCoreSegment(version string) string {
	core, _ := splitPrerelease(strings.TrimSpace(version))
	return core
}

func numericParts(core string) []int {
	parts := strings.Split(core, ".")
	result := make([]int, 0, len(parts))
	for _, part := range parts {
		value, err := strconv.Atoi(part)
		if err != nil {
			return nil
		}
		result = append(result, value)
	}
	return result
}

func numericPart(parts []int, index int) int {
	if index < 0 || index >= len(parts) {
		return 0
	}
	return parts[index]
}

func numeric(value string) bool {
	if value == "" {
		return false
	}
	for _, r := range value {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func compareSegments(a, b string) int {
	left := versionSegments(a)
	right := versionSegments(b)
	length := len(left)
	if len(right) > length {
		length = len(right)
	}
	for index := 0; index < length; index++ {
		leftSegment := segmentAt(left, index)
		rightSegment := segmentAt(right, index)
		if comparison := compareSegment(leftSegment, rightSegment); comparison != 0 {
			return comparison
		}
	}
	return 0
}

type versionSegment struct {
	value   string
	numeric bool
	number  int
	missing bool
}

func versionSegments(value string) []versionSegment {
	value = strings.TrimSpace(value)
	value = strings.TrimPrefix(strings.TrimPrefix(value, "v"), "V")
	parts := strings.FieldsFunc(value, func(r rune) bool {
		return r == '.' || r == '-' || r == '_' || r == '+'
	})
	result := make([]versionSegment, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			continue
		}
		segment := versionSegment{value: part}
		if numeric(part) {
			segment.numeric = true
			segment.number, _ = strconv.Atoi(part)
		}
		result = append(result, segment)
	}
	return result
}

func segmentAt(segments []versionSegment, index int) versionSegment {
	if index >= len(segments) {
		return versionSegment{missing: true}
	}
	return segments[index]
}

func compareSegment(left, right versionSegment) int {
	if left.missing && right.missing {
		return 0
	}
	if left.missing {
		if right.numeric {
			return -1
		}
		return 1
	}
	if right.missing {
		if left.numeric {
			return 1
		}
		return -1
	}
	switch {
	case left.numeric && right.numeric:
		if left.number < right.number {
			return -1
		}
		if left.number > right.number {
			return 1
		}
		return 0
	case left.numeric:
		return 1
	case right.numeric:
		return -1
	default:
		return strings.Compare(left.value, right.value)
	}
}

func firstNumericSegment(version string) string {
	for _, segment := range versionSegments(version) {
		if segment.numeric {
			return strconv.Itoa(segment.number)
		}
	}
	return ""
}

func firstNumericSegments(version string, count int) string {
	result := make([]string, 0, count)
	for _, segment := range versionSegments(version) {
		if segment.numeric {
			result = append(result, strconv.Itoa(segment.number))
			if len(result) == count {
				break
			}
		}
	}
	return strings.Join(result, ".")
}
