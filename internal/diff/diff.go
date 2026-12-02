// Package diff compares exported API snapshots.
package diff

import (
	"fmt"
	"sort"
	"strings"

	"github.com/cookiengineer/patchmap/pkg/model"
)

// Compare computes the exported API difference between two snapshots.
func Compare(before, after *model.Snapshot) *model.APIDiff {
	result := &model.APIDiff{}
	if before != nil {
		result.Module = before.ModulePath
		result.From = before.Component.Version
	}
	if after != nil {
		if result.Module == "" {
			result.Module = after.ModulePath
		}
		result.To = after.Component.Version
	}
	if before == nil || after == nil {
		return result
	}

	beforePackages := packageMap(before)
	afterPackages := packageMap(after)
	packageNames := make([]string, 0, len(beforePackages)+len(afterPackages))
	seen := make(map[string]bool)
	for name := range beforePackages {
		packageNames = append(packageNames, name)
		seen[name] = true
	}
	for name := range afterPackages {
		if !seen[name] {
			packageNames = append(packageNames, name)
		}
	}
	sort.Strings(packageNames)

	for _, name := range packageNames {
		beforePackage := beforePackages[name]
		afterPackage := afterPackages[name]
		changes := comparePackage(beforePackage, afterPackage)
		if len(changes) == 0 {
			continue
		}
		result.Packages = append(result.Packages, model.PackageDiff{Package: name, Changes: changes})
		for _, change := range changes {
			switch change.Kind {
			case model.ChangeAdded:
				result.Summary.Added++
			case model.ChangeRemoved:
				result.Summary.Removed++
			case model.ChangeChanged:
				result.Summary.Changed++
			}
			if change.BodyChanged {
				result.Summary.BodyChanged++
			}
			if change.Breaking {
				result.Summary.Breaking++
			}
		}
	}
	result.Summary.Packages = len(result.Packages)
	return result
}

func packageMap(snapshot *model.Snapshot) map[string]*model.PackageSnapshot {
	result := make(map[string]*model.PackageSnapshot)
	if snapshot == nil {
		return result
	}
	for index := range snapshot.Packages {
		pkg := &snapshot.Packages[index]
		result[pkg.ImportPath] = pkg
	}
	return result
}

func comparePackage(before, after *model.PackageSnapshot) []model.SymbolChange {
	if before == nil && after == nil {
		return nil
	}
	beforeSymbols := symbolMap(before)
	afterSymbols := symbolMap(after)
	keys := make([]string, 0, len(beforeSymbols)+len(afterSymbols))
	seen := make(map[string]bool)
	for key := range beforeSymbols {
		keys = append(keys, key)
		seen[key] = true
	}
	for key := range afterSymbols {
		if !seen[key] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)

	changes := make([]model.SymbolChange, 0)
	for _, key := range keys {
		beforeSymbol := beforeSymbols[key]
		afterSymbol := afterSymbols[key]
		switch {
		case beforeSymbol == nil && afterSymbol != nil:
			changes = append(changes, model.SymbolChange{
				Ref:      afterSymbol.Ref,
				Kind:     model.ChangeAdded,
				Category: model.CategoryAPI,
				After:    afterSymbol,
				Details:  []string{"symbol added"},
			})
		case beforeSymbol != nil && afterSymbol == nil:
			changes = append(changes, model.SymbolChange{
				Ref:      beforeSymbol.Ref,
				Kind:     model.ChangeRemoved,
				Category: model.CategoryAPI,
				Before:   beforeSymbol,
				Breaking: true,
				Details:  []string{"symbol removed"},
			})
		case beforeSymbol != nil && afterSymbol != nil:
			if change, ok := compareSymbol(beforeSymbol, afterSymbol); ok {
				changes = append(changes, change)
			}
		}
	}
	return changes
}

func symbolMap(pkg *model.PackageSnapshot) map[string]*model.Symbol {
	result := make(map[string]*model.Symbol)
	if pkg == nil {
		return result
	}
	for index := range pkg.Symbols {
		symbol := &pkg.Symbols[index]
		result[symbol.Ref.Key()] = symbol
	}
	return result
}

func compareSymbol(before, after *model.Symbol) (model.SymbolChange, bool) {
	change := model.SymbolChange{
		Ref:    before.Ref,
		Kind:   model.ChangeChanged,
		Before: before,
		After:  after,
	}
	details := make([]string, 0)
	breaking := false
	category := model.CategoryAPI

	if before.Ref.Kind != after.Ref.Kind {
		details = append(details, fmt.Sprintf("kind changed from %s to %s", before.Ref.Kind, after.Ref.Kind))
		breaking = true
	}
	switch {
	case before.Ref.Kind == model.SymbolConst || after.Ref.Kind == model.SymbolConst ||
		before.Ref.Kind == model.SymbolVar || after.Ref.Kind == model.SymbolVar:
		if before.Underlying != after.Underlying {
			details = append(details, "type changed")
			breaking = true
			category = model.CategoryType
		} else if before.Signature != after.Signature {
			details = append(details, "value or initializer changed")
			category = model.CategoryConst
		}
	case before.Ref.Kind == model.SymbolType || after.Ref.Kind == model.SymbolType:
		if before.TypeParamsSignature != after.TypeParamsSignature {
			details = append(details, "type parameters changed")
			breaking = true
			category = model.CategoryType
		}
		if before.Alias != after.Alias {
			details = append(details, "type alias/definition changed")
			breaking = true
			category = model.CategoryType
		}
		beforeStruct := strings.HasPrefix(before.Underlying, "struct{")
		afterStruct := strings.HasPrefix(after.Underlying, "struct{")
		if beforeStruct && afterStruct {
			// Struct shape is compared field-by-field below. This avoids
			// treating an added exported field as a breaking underlying-type
			// change.
		} else if before.Underlying != after.Underlying {
			details = append(details, "underlying type changed")
			breaking = true
			category = model.CategoryType
		} else if before.Signature != after.Signature {
			details = append(details, "type declaration changed")
			breaking = true
			category = model.CategorySignature
		}
	default:
		beforeSignature := before.TypeSignature
		if beforeSignature == "" {
			beforeSignature = before.Signature
		}
		afterSignature := after.TypeSignature
		if afterSignature == "" {
			afterSignature = after.Signature
		}
		if beforeSignature != afterSignature {
			details = append(details, "signature changed")
			breaking = true
			category = model.CategorySignature
		}
		if before.Underlying != after.Underlying {
			details = append(details, "underlying type changed")
			breaking = true
			category = model.CategoryType
		}
	}

	fieldDetails, fieldBreaking := compareFields(before.Fields, after.Fields)
	if len(fieldDetails) > 0 {
		details = append(details, fieldDetails...)
		category = model.CategoryField
	}
	if fieldBreaking {
		breaking = true
	}

	if !equalStrings(before.Embeds, after.Embeds) {
		details = append(details, "embedded types changed")
		breaking = true
		if category == model.CategoryAPI {
			category = model.CategoryType
		}
	}

	if before.Deprecated != after.Deprecated {
		if after.Deprecated {
			details = append(details, "symbol is now deprecated")
		} else {
			details = append(details, "symbol is no longer deprecated")
		}
		if category == model.CategoryAPI {
			category = model.CategoryDocs
		}
	}

	change.BodyChanged = before.BodyHash != "" && after.BodyHash != "" && before.BodyHash != after.BodyHash
	if change.BodyChanged {
		details = append(details, "implementation body changed")
		if category == model.CategoryAPI {
			category = model.CategoryBody
		}
	}

	if len(details) == 0 {
		return model.SymbolChange{}, false
	}
	if len(details) == 1 && !breaking && change.BodyChanged {
		change.Kind = model.ChangeBodyChanged
	}
	change.Category = category
	change.Breaking = breaking
	change.Details = details
	return change, true
}

func compareFields(before, after []model.Field) ([]string, bool) {
	beforeMap := fieldMap(before)
	afterMap := fieldMap(after)
	details := make([]string, 0)
	breaking := false

	names := make([]string, 0, len(beforeMap)+len(afterMap))
	seen := make(map[string]bool)
	for name := range beforeMap {
		names = append(names, name)
		seen[name] = true
	}
	for name := range afterMap {
		if !seen[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	for _, name := range names {
		beforeField, inBefore := beforeMap[name]
		afterField, inAfter := afterMap[name]
		switch {
		case inBefore && !inAfter:
			details = append(details, "field "+name+" removed")
			breaking = true
		case !inBefore && inAfter:
			details = append(details, "field "+name+" added (unkeyed literals may break)")
			if afterField.Embedded {
				breaking = true
			}
		case inBefore && inAfter:
			if beforeField.Type != afterField.Type {
				details = append(details, "field "+name+" type changed")
				breaking = true
			}
			if beforeField.Tag != afterField.Tag {
				details = append(details, "field "+name+" tag changed")
			}
			if beforeField.Embedded != afterField.Embedded {
				details = append(details, "field "+name+" embedding changed")
				breaking = true
			}
		}
	}
	return details, breaking
}

func fieldMap(fields []model.Field) map[string]model.Field {
	result := make(map[string]model.Field, len(fields))
	for _, field := range fields {
		result[field.Name] = field
	}
	return result
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}
