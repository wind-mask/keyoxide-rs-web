//go:build js && wasm

package main

import "github.com/syumai/workers"

func serveApp() {
	client := NewASPEHTTPClient()
	configureASPEHTTPClients(client)
	workers.Serve(newApp(client, nil).routes())
}
