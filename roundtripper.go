package gogss

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/pdvcs/gogss/internal/gssapi"
)

// Standard Negotiate exchanges complete quickly; this bound prevents infinite
// retry loops when a server keeps returning continuation challenges.
const maxNegotiationRounds = 8
const maxDrainBytes = 16 << 10

var errTooManyNegotiateRounds = errors.New("gogss: exceeded maximum Negotiate round trips")

var newGSSClient = func() (gssClient, error) {
	return gssapi.NewClient()
}

type gssClient interface {
	InitSecurityContext(targetSPN string, inputToken []byte) ([]byte, bool, error)
	Close() error
}

// Transport is an [http.RoundTripper] that transparently handles SPNEGO
// (Kerberos) authentication using the macOS GSS.framework.
//
// The zero value is ready to use and wraps [http.DefaultTransport]. Set [Transport.Base]
// to wrap a custom transport instead.
//
// Requests with bodies are retried only when [http.Request.GetBody] is set.
// Requests created with [http.NewRequest] from a [strings.Reader], [bytes.Reader],
// or [bytes.Buffer] get this automatically. A streaming body without GetBody
// returns an error if authentication requires a retry.
type Transport struct {
	// Base is the underlying RoundTripper. If nil, http.DefaultTransport is used.
	Base http.RoundTripper
}

type closeIdler interface {
	CloseIdleConnections()
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}

	// Initial request.
	resp, err := base.RoundTrip(req)
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusUnauthorized {
		return resp, nil
	}

	challengeToken, hasNegotiate, err := negotiateChallengeToken(resp)
	if err != nil {
		drainAndCloseResponse(resp)
		return nil, err
	}
	if !hasNegotiate {
		return resp, nil
	}

	if req.Body != nil && req.GetBody == nil {
		drainAndCloseResponse(resp)
		return nil, fmt.Errorf("gogss: request body cannot be retried without GetBody")
	}

	// Generate the Negotiate token.
	client, err := newGSSClient()
	if err != nil {
		drainAndCloseResponse(resp)
		return nil, fmt.Errorf("gogss: %w", err)
	}
	defer client.Close()

	// SPN = HTTP/hostname
	host := req.URL.Hostname()
	spn := "HTTP/" + host

	for attempt := 0; attempt < maxNegotiationRounds; attempt++ {
		// Drain and close the previous response body so the connection can be reused.
		drainAndCloseResponse(resp)

		token, continueNeeded, err := client.InitSecurityContext(spn, challengeToken)
		if err != nil {
			return nil, fmt.Errorf("gogss: failed to init context for %s: %w", spn, err)
		}
		if len(token) == 0 {
			return nil, errors.New("gogss: GSS-API returned an empty Negotiate token")
		}

		retryReq, err := cloneRequest(req)
		if err != nil {
			return nil, err
		}
		retryReq.Header.Set("Authorization", "Negotiate "+base64.StdEncoding.EncodeToString(token))

		resp, err = base.RoundTrip(retryReq)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusUnauthorized {
			return resp, nil
		}

		challengeToken, hasNegotiate, err = negotiateChallengeToken(resp)
		if err != nil {
			drainAndCloseResponse(resp)
			return nil, err
		}
		if !hasNegotiate || !continueNeeded {
			return resp, nil
		}
	}

	drainAndCloseResponse(resp)
	return nil, errTooManyNegotiateRounds
}

// CloseIdleConnections forwards idle-connection cleanup to the wrapped
// transport when it supports it.
func (t *Transport) CloseIdleConnections() {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	if tr, ok := base.(closeIdler); ok {
		tr.CloseIdleConnections()
	}
}

func cloneRequest(req *http.Request) (*http.Request, error) {
	retryReq := req.Clone(req.Context())
	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return nil, fmt.Errorf("gogss: failed to clone request body: %w", err)
		}
		retryReq.Body = body
	}
	return retryReq, nil
}

func negotiateChallengeToken(resp *http.Response) ([]byte, bool, error) {
	for _, value := range resp.Header.Values("WWW-Authenticate") {
		scheme, token, _ := strings.Cut(strings.TrimSpace(value), " ")
		if !strings.EqualFold(scheme, "Negotiate") {
			continue
		}
		token = strings.TrimSpace(token)
		if token == "" {
			return nil, true, nil
		}
		decoded, err := base64.StdEncoding.DecodeString(token)
		if err != nil {
			var rawErr error
			decoded, rawErr = base64.RawStdEncoding.DecodeString(strings.TrimRight(token, "="))
			if rawErr != nil {
				return nil, false, fmt.Errorf("gogss: invalid Negotiate challenge token %q: %w", token, rawErr)
			}
		}
		return decoded, true, nil
	}
	return nil, false, nil
}

func drainAndCloseResponse(resp *http.Response) {
	limited := &io.LimitedReader{R: resp.Body, N: maxDrainBytes + 1}
	_, _ = io.Copy(io.Discard, limited)
	resp.Body.Close()
}
