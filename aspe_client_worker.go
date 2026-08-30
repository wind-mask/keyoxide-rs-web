//go:build js && wasm

package main

import (
	"net/http"

	"github.com/syumai/workers/cloudflare"
	"github.com/syumai/workers/cloudflare/fetch"
)

func matrixAccessToken() string {
	return cloudflare.Getenv("MATRIX_ACCESS_TOKEN")
}

func NewASPEHTTPClient() *http.Client {
	return fetch.NewClient().HTTPClient(fetch.RedirectModeError)
}
