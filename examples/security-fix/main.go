package main

import (
	"bytes"
	"fmt"

	"github.com/yuin/goldmark"
)

func main() {
	var output bytes.Buffer
	if err := goldmark.Convert([]byte("# patchmap\n"), &output); err != nil {
		panic(err)
	}
	fmt.Print(output.String())
}
