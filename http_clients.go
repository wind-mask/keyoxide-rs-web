package main

import (
	"net/http"

	"codeberg.org/wind_mask/ariadne-identity-go/serviceProviders/utils"
)

func configureASPEHTTPClients(client *http.Client) {
	http.DefaultClient = client
	utils.HttpClient = *client
}
