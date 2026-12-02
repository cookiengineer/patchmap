package main

import (
	"fmt"

	"github.com/google/uuid"
)

func Version() string {
	return "v1"
}

func main() {
	id := uuid.New()
	fmt.Println(Version(), id.String(), uuid.MustParse(id.String()).Version())
}
