# gogss

A pure Go library for Kerberos HTTP authentication (SPNEGO) on macOS using the system `GSS.framework` via `purego`.

## Features

- **No cgo**: Works without a C compiler or the macOS SDK.
- **Cross-compilable**: Can be cross-compiled from Linux targeting macOS; no C toolchain or macOS SDK is required on the build machine.
- **Zero Configuration**: Uses the system's existing Kerberos tickets (from `kinit` or MDM).
- **Entitlement-Free**: Does not require private Mach IPC entitlements because it uses the public GSS-API.
- **HTTP Transport Integration**: Implements `http.RoundTripper`, including multi-step Negotiate exchanges and optional wrapping of an existing transport.

## Installation

Requires Go 1.24+.

```bash
go get github.com/pdvcs/gogss
```

## Usage

Wrap your `http.Client` transport with `gogss.Transport`:

```go
import (
	"net/http"

	"github.com/pdvcs/gogss"
)

func main() {
	client := &http.Client{
		Transport: &gogss.Transport{},
	}

	resp, err := client.Get("http://your-kerberized-service.local")
	// ...
}
```

`Transport` sends the original request first. If the server responds with
`401 Unauthorized` and a `WWW-Authenticate: Negotiate` challenge, it generates a
token for `HTTP/<hostname>` and retries with an `Authorization: Negotiate ...`
header. Continuation tokens from the server are supported, with a fixed
round-trip limit to avoid endless retry loops.

By default, `Transport` uses `http.DefaultTransport`. Set `Base` to wrap a
custom transport:

```go
client := &http.Client{
	Transport: &gogss.Transport{
		Base: http.DefaultTransport,
	},
}
```

Requests with bodies can be retried only when `req.GetBody` is available.
Requests created with `http.NewRequest` or `http.NewRequestWithContext` from a
`bytes.Buffer`, `bytes.Reader`, or `strings.Reader` get this automatically. A
streaming body without `GetBody` returns an error if authentication requires a
retry.

`Transport.CloseIdleConnections` forwards to the wrapped transport when it
supports that method.

## Usage - Example

An example program is included in `examples/gssdemo`.

```bash
go run ./examples/gssdemo/ http://web.maclab.local
```

## Testing

To run the automated tests:

```bash
go test ./...
```

The test suite includes:
- **Compatibility Tests**: Verifies that the macOS `GSS.framework` symbols are correctly loaded.
- **Transport Tests**: Verifies retry behavior, body replay handling, multi-step Negotiate exchanges, and idle connection cleanup using mock round trippers.

If local macOS test binaries fail before the test suite starts because of a
toolchain or dynamic-linker issue, you can force cgo off when running tests:

```bash
CGO_ENABLED=0 go test ./...
```

`gogss` does not require cgo; this only changes how the local Go toolchain
builds the test binary.

## How it works

On macOS, `gogss` uses `purego` to dynamically load `/System/Library/Frameworks/GSS.framework/GSS`.
This means the library can be built on non-macOS hosts for a macOS target, but the resulting binary still requires macOS at runtime.
It calls `gss_init_sec_context` to generate the SPNEGO tokens. Since this is a public system API,
the OS handles the communication with the Kerberos Cache Manager (KCM) daemon securely, avoiding
the need for special entitlements.

Non-Darwin builds compile, but GSS-API client creation returns an unsupported
platform error at runtime.

## License

MIT
