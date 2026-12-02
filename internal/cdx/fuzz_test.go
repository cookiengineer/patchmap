package cdx

import "testing"

func FuzzParsePURL(f *testing.F) {
	for _, seed := range []string{
		"pkg:golang/github.com/foo/bar@v1.2.3?type=module",
		"pkg:golang/github.com/foo/bar@v2.0.0+incompatible",
		"pkg:npm/%40scope/name@1.0.0",
		"pkg:maven/org.example/artifact@1.0.0?type=jar",
		"",
		"not-a-purl",
		"pkg:",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		_, _, _, _, _ = ParsePURL(value)
	})
}
