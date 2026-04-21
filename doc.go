// Package gogss provides an [http.RoundTripper] that performs SPNEGO/Kerberos
// authentication on macOS using the system GSS.framework via purego (no cgo).
//
// # Basic usage
//
//	client := &http.Client{
//	    Transport: &gogss.Transport{},
//	}
//	resp, err := client.Get("http://kerberized-service.example.com/api")
//
// [Transport] sends the initial request unauthenticated. If the server responds
// with 401 and a WWW-Authenticate: Negotiate header, Transport generates an
// SPNEGO token via the macOS GSS framework and retries automatically.
// Continuation tokens from the server are supported up to a fixed round-trip
// limit.
//
// On non-macOS platforms the package compiles, but Transport.RoundTrip returns
// an error indicating that GSS-API is not available on the current platform.
package gogss
