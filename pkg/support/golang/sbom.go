package golang

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/cookiengineer/patchmap/internal/cdx"
	"github.com/cookiengineer/patchmap/internal/gomod"
	"github.com/cookiengineer/patchmap/pkg/model"
	"github.com/cookiengineer/patchmap/pkg/support"
)

// GenerateSBOM implements support.SBOMGenerator for local Go modules.
func (s *Support) GenerateSBOM(ctx context.Context, target support.Target) (*model.SBOM, error) {
	dir := target.Dir
	if dir == "" {
		dir = target.Repository.Dir
	}
	if dir == "" {
		return nil, fmt.Errorf("go SBOM: repository directory is required")
	}

	modules, err := gomod.ListModules(ctx, dir)
	if err != nil {
		return nil, err
	}
	main, ok := gomod.MainModule(modules)
	if !ok {
		return nil, fmt.Errorf("go SBOM: no main module found in %s", dir)
	}

	edges, err := gomod.Graph(ctx, dir)
	if err != nil {
		return nil, err
	}

	mainVersion := main.Version
	if mainVersion == "" && target.Component.Version != "" {
		mainVersion = target.Component.Version
	}
	mainComponent := model.Component{
		Ecosystem:  model.EcosystemGo,
		Module:     main.Path,
		Version:    mainVersion,
		PURL:       cdx.GoPURL(main.Path, mainVersion, s.goos, s.goarch),
		BOMRef:     cdx.GoBOMRef(main.Path, mainVersion),
		Main:       true,
		Properties: map[string]string{"cdx:gomod:go_version": main.GoVersion},
	}

	refs := map[string]string{
		coordinates(main.Path, main.Version): mainComponent.BOMRef,
		coordinates(main.Path, ""):           mainComponent.BOMRef,
	}

	components := make([]model.Component, 0, len(modules)-1)
	for _, module := range modules {
		if module.Main {
			continue
		}
		component := model.Component{
			Ecosystem:  model.EcosystemGo,
			Module:     module.Path,
			Version:    module.Version,
			PURL:       cdx.GoPURL(module.Path, module.Version, s.goos, s.goarch),
			BOMRef:     cdx.GoBOMRef(module.Path, module.Version),
			Scope:      model.ScopeRequired,
			Properties: make(map[string]string),
		}
		if module.Indirect {
			component.Properties["cdx:gomod:indirect"] = "true"
		}
		if module.Replace != nil {
			// Keep the original module identity for dependency analysis. The
			// replacement is recorded as metadata so local development
			// replacements do not turn into bogus "../dep" components.
			component.Properties["cdx:gomod:replace"] = module.Replace.Path + "@" + module.Replace.Version
			if module.Version == "" {
				component.Module = module.Replace.Path
				component.Version = module.Replace.Version
				component.PURL = cdx.GoPURL(component.Module, component.Version, s.goos, s.goarch)
				component.BOMRef = cdx.GoBOMRef(component.Module, component.Version)
			}
		}
		if hash, ok := hashFromSum(module.Sum); ok {
			component.Hashes = append(component.Hashes, model.Hash{Algorithm: "SHA-256", Value: hash})
		}
		if module.GoVersion != "" {
			component.Properties["cdx:gomod:go_version"] = module.GoVersion
		}
		refs[coordinates(module.Path, module.Version)] = component.BOMRef
		components = append(components, component)
	}

	sort.Slice(components, func(i, j int) bool {
		return components[i].BOMRef < components[j].BOMRef
	})

	mainKey := coordinates(main.Path, main.Version)
	for index := range components {
		for _, edge := range edges {
			if edge.From != mainKey && edge.From != coordinates(main.Path, "") {
				continue
			}
			if edge.To == coordinates(components[index].Module, components[index].Version) {
				components[index].Direct = true
			}
		}
	}

	modelEdges := make([]model.Edge, 0, len(edges))
	for _, edge := range edges {
		from := refs[edge.From]
		if from == "" {
			path, version := splitCoordinates(edge.From)
			from = cdx.GoBOMRef(path, version)
		}
		to := refs[edge.To]
		if to == "" {
			path, version := splitCoordinates(edge.To)
			to = cdx.GoBOMRef(path, version)
		}
		modelEdges = append(modelEdges, model.Edge{From: from, To: to})
	}

	sort.Slice(modelEdges, func(i, j int) bool {
		if modelEdges[i].From == modelEdges[j].From {
			return modelEdges[i].To < modelEdges[j].To
		}
		return modelEdges[i].From < modelEdges[j].From
	})
	sbom := &model.SBOM{
		Main:        &mainComponent,
		Components:  components,
		Edges:       modelEdges,
		Source:      dir,
		SpecVersion: "1.7",
	}
	return sbom, nil
}

func hashFromSum(sum string) (string, bool) {
	if !strings.HasPrefix(sum, "h1:") {
		return "", false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(sum, "h1:"))
	if err != nil {
		return "", false
	}
	return hex.EncodeToString(decoded), true
}

func coordinates(path, version string) string {
	if version == "" {
		return path
	}
	return path + "@" + version
}

func splitCoordinates(value string) (string, string) {
	if index := strings.LastIndexByte(value, '@'); index >= 0 {
		return value[:index], value[index+1:]
	}
	return value, ""
}
