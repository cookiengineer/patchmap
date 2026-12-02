package main

import (
	"fmt"

	"golang.org/x/text/message/pipeline"
)

func main() {
	config := &pipeline.Config{
		Packages: []string{"."},
	}
	locale, err := pipeline.Extract(config)
	if err != nil {
		panic(err)
	}
	fmt.Println(locale.Language)
}
