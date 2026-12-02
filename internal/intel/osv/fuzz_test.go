package osv

import "testing"

func FuzzRangeAffects(f *testing.F) {
	f.Add("v1.0.0", "0", "1.2.0")
	f.Add("v0.0.0-20200101000000-abcdefabcdef", "0", "0.1.0")
	f.Add("not-a-version", "0", "1.0.0")
	f.Fuzz(func(t *testing.T, version, introduced, fixed string) {
		rng := Range{Type: "SEMVER", Events: []map[string]string{
			{"introduced": introduced},
			{"fixed": fixed},
		}}
		_ = rangeAffects(rng, version)
	})
}
