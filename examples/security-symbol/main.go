package main

import (
	"fmt"

	"golang.org/x/crypto/ssh"
)

func main() {
	config := &ssh.ServerConfig{}
	conn, channels, requests, err := ssh.NewServerConn(nil, config)
	fmt.Println(conn, channels, requests, err)
}
