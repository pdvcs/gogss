package gogss_test

import (
	"fmt"
	"net/http"

	"github.com/pdvcs/gogss"
)

func ExampleTransport() {
	client := &http.Client{
		Transport: &gogss.Transport{},
	}
	resp, err := client.Get("http://kerberized-service.example.com/")
	if err != nil {
		// handle error
		return
	}
	defer resp.Body.Close()
	fmt.Println(resp.Status)
}

func ExampleTransport_base() {
	// Wrap a custom transport — useful when you need to configure TLS,
	// timeouts, or proxies in addition to SPNEGO authentication.
	client := &http.Client{
		Transport: &gogss.Transport{
			Base: http.DefaultTransport,
		},
	}
	resp, err := client.Get("http://kerberized-service.example.com/")
	if err != nil {
		// handle error
		return
	}
	defer resp.Body.Close()
	fmt.Println(resp.Status)
}
