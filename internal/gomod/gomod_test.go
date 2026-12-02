package gomod

import (
	"strings"
	"testing"
)

func TestParseList(t *testing.T) {
	input := `{"Path":"example.com/main","Main":true,"Dir":"/tmp/main","GoVersion":"1.27"}
{"Path":"example.com/dep","Version":"v1.2.3","Sum":"h1:abc","Indirect":true}
`
	modules, err := ParseList(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(modules) != 2 {
		t.Fatalf("got %d modules", len(modules))
	}
	main, ok := MainModule(modules)
	if !ok || main.Path != "example.com/main" {
		t.Fatalf("unexpected main: %#v", main)
	}
	if modules[1].Sum != "h1:abc" || !modules[1].Indirect {
		t.Fatalf("unexpected dependency: %#v", modules[1])
	}
}

func TestParseGraph(t *testing.T) {
	input := `example.com/main example.com/a@v1.0.0
example.com/main example.com/b@v2.0.0
example.com/a@v1.0.0 example.com/b@v2.0.0
go@1.27.1 example.com/main
`
	edges, err := ParseGraph(strings.NewReader(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(edges) != 3 {
		t.Fatalf("got %d edges: %#v", len(edges), edges)
	}
	if edges[0].From != "example.com/main" || edges[0].To != "example.com/a@v1.0.0" {
		t.Fatalf("unexpected first edge: %#v", edges[0])
	}
}
