package sbom

import (
	"sort"

	"github.com/cookiengineer/patchmap/internal/cdx"
	"github.com/cookiengineer/patchmap/pkg/model"
)

// NewComponent creates a component with a canonical purl and BOM reference.
func NewComponent(ecosystem model.Ecosystem, module, version string) model.Component {
	purl := cdx.PURL(ecosystem, module, version)
	component := model.Component{
		Ecosystem: ecosystem,
		Module:    module,
		Version:   version,
		PURL:      purl,
		BOMRef:    purl,
	}
	if component.BOMRef == "" {
		component.BOMRef = module + "@" + version
	}
	return component
}

// AddEdge appends an edge when both references are non-empty.
func AddEdge(edges []model.Edge, from, to string) []model.Edge {
	if from == "" || to == "" || from == to {
		return edges
	}
	for _, edge := range edges {
		if edge.From == from && edge.To == to {
			return edges
		}
	}
	return append(edges, model.Edge{From: from, To: to})
}

// SortComponents sorts components by BOM reference.
func SortComponents(components []model.Component) {
	sort.Slice(components, func(i, j int) bool {
		if components[i].BOMRef == components[j].BOMRef {
			return components[i].Coordinates() < components[j].Coordinates()
		}
		return components[i].BOMRef < components[j].BOMRef
	})
}

// SortEdges sorts dependency edges deterministically.
func SortEdges(edges []model.Edge) {
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].From == edges[j].From {
			return edges[i].To < edges[j].To
		}
		return edges[i].From < edges[j].From
	})
}
