package gogss

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func TestTransportRetriesWithAuthorizationAndBody(t *testing.T) {
	restore := stubGSSClient(t, fakeGSSClient{token: []byte("token")})

	base := &recordingRoundTripper{
		responses: []*http.Response{
			newUnauthorizedResponse(newTrackingBody("challenge")),
			newOKResponse("ok"),
		},
	}

	req, err := http.NewRequest(http.MethodPost, "http://example.test/resource", strings.NewReader("payload"))
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}

	resp, err := (&Transport{Base: base}).RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()

	if len(base.requests) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(base.requests))
	}
	if got := base.requests[1].Header.Get("Authorization"); got != "Negotiate dG9rZW4=" {
		t.Fatalf("unexpected Authorization header: %q", got)
	}
	if got := base.bodies[0]; got != "payload" {
		t.Fatalf("unexpected initial request body: %q", got)
	}
	if got := base.bodies[1]; got != "payload" {
		t.Fatalf("unexpected retried request body: %q", got)
	}
	if got := *restore.calls; len(got) != 1 || got[0].targetSPN != "HTTP/example.test" || got[0].inputToken != nil {
		t.Fatalf("unexpected GSS calls: %#v", got)
	}
}

func TestTransportRejectsNonReplayableRequestBodies(t *testing.T) {
	stubGSSClient(t, fakeGSSClient{token: []byte("token")})
	body := newTrackingBody("challenge")

	base := &recordingRoundTripper{
		responses: []*http.Response{
			newUnauthorizedResponse(body),
		},
	}

	req := &http.Request{
		Method: http.MethodPost,
		URL:    mustParseURL(t, "http://example.test/resource"),
		Header: make(http.Header),
		Body:   io.NopCloser(strings.NewReader("payload")),
	}

	_, err := (&Transport{Base: base}).RoundTrip(req)
	if err == nil {
		t.Fatal("expected error for non-replayable request body")
	}
	if !strings.Contains(err.Error(), "cannot be retried without GetBody") {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(base.requests) != 1 {
		t.Fatalf("expected 1 request, got %d", len(base.requests))
	}
	if !body.drained {
		t.Fatal("expected 401 body to be drained for non-replayable request body")
	}
	if !body.closed {
		t.Fatal("expected 401 body to be closed for non-replayable request body")
	}
}

func TestTransportCloseIdleConnectionsForwardsToBase(t *testing.T) {
	base := &closeIdleRecordingRoundTripper{}
	transport := &Transport{Base: base}

	transport.CloseIdleConnections()

	if base.closeIdleCalls != 1 {
		t.Fatalf("expected 1 CloseIdleConnections call, got %d", base.closeIdleCalls)
	}
}

func TestTransportCloseIdleConnectionsWithNilBase(t *testing.T) {
	(&Transport{}).CloseIdleConnections()
}

func TestTransportHandlesMultiStepNegotiation(t *testing.T) {
	restore := stubGSSClient(t, fakeGSSClient{
		steps: []fakeGSSResult{
			{token: []byte("token1"), continueNeeded: true},
			{token: []byte("token2"), continueNeeded: false},
		},
	})

	base := &recordingRoundTripper{
		responses: []*http.Response{
			newUnauthorizedResponse(io.NopCloser(strings.NewReader("challenge"))),
			newUnauthorizedResponseWithToken(io.NopCloser(strings.NewReader("challenge2")), []byte("server-token")),
			newOKResponse("ok"),
		},
	}

	req, err := http.NewRequest(http.MethodGet, "http://example.test/resource", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}

	resp, err := (&Transport{Base: base}).RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	resp.Body.Close()

	if len(base.requests) != 3 {
		t.Fatalf("expected 3 requests, got %d", len(base.requests))
	}
	if got := base.requests[1].Header.Get("Authorization"); got != "Negotiate dG9rZW4x" {
		t.Fatalf("unexpected first Authorization header: %q", got)
	}
	if got := base.requests[2].Header.Get("Authorization"); got != "Negotiate dG9rZW4y" {
		t.Fatalf("unexpected second Authorization header: %q", got)
	}
	wantCalls := []gssCall{
		{targetSPN: "HTTP/example.test", inputToken: nil},
		{targetSPN: "HTTP/example.test", inputToken: []byte("server-token")},
	}
	if !slices.EqualFunc(*restore.calls, wantCalls, equalGSSCall) {
		t.Fatalf("unexpected GSS calls: %#v", *restore.calls)
	}
}

func TestTransportDrainsUnauthorizedResponseBody(t *testing.T) {
	stubGSSClient(t, fakeGSSClient{token: []byte("token")})
	body := newTrackingBody("challenge")

	base := &recordingRoundTripper{
		responses: []*http.Response{
			newUnauthorizedResponse(body),
			newOKResponse("ok"),
		},
	}

	req, err := http.NewRequest(http.MethodGet, "http://example.test/resource", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}

	resp, err := (&Transport{Base: base}).RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	resp.Body.Close()

	if !body.drained {
		t.Fatal("expected unauthorized response body to be drained before close")
	}
	if !body.closed {
		t.Fatal("expected unauthorized response body to be closed")
	}
	if body.closeCount != 1 {
		t.Fatalf("expected unauthorized response body to be closed once, got %d", body.closeCount)
	}
}

func TestTransportReturnsInitialResponseWithoutNegotiate(t *testing.T) {
	base := &recordingRoundTripper{
		responses: []*http.Response{
			newResponse(http.StatusOK, io.NopCloser(strings.NewReader("ok")), nil),
		},
	}

	req, err := http.NewRequest(http.MethodGet, "http://example.test/resource", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}

	resp, err := (&Transport{Base: base}).RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()

	if len(base.requests) != 1 {
		t.Fatalf("expected 1 request, got %d", len(base.requests))
	}
}

func TestTransportReturnsInitialUnauthorizedWithoutNegotiateHeader(t *testing.T) {
	base := &recordingRoundTripper{
		responses: []*http.Response{
			newResponse(http.StatusUnauthorized, io.NopCloser(strings.NewReader("not for you")), http.Header{
				"WWW-Authenticate": []string{`Basic realm="server"`},
			}),
		},
	}

	req, err := http.NewRequest(http.MethodGet, "http://example.test/resource", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}

	resp, err := (&Transport{Base: base}).RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 response, got %d", resp.StatusCode)
	}
	if len(base.requests) != 1 {
		t.Fatalf("expected 1 request, got %d", len(base.requests))
	}
}

func TestTransportIgnoresMalformedNegotiateHeaderOnNonUnauthorizedResponse(t *testing.T) {
	body := newTrackingBody("ok")
	base := &recordingRoundTripper{
		responses: []*http.Response{
			newResponse(http.StatusOK, body, http.Header{
				"WWW-Authenticate": []string{"Negotiate %%%invalid%%%"},
			}),
		},
	}

	req, err := http.NewRequest(http.MethodGet, "http://example.test/resource", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}

	resp, err := (&Transport{Base: base}).RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 response, got %d", resp.StatusCode)
	}
	if len(base.requests) != 1 {
		t.Fatalf("expected 1 request, got %d", len(base.requests))
	}
}

func TestTransportAcceptsUnpaddedNegotiateChallengeToken(t *testing.T) {
	restore := stubGSSClient(t, fakeGSSClient{
		steps: []fakeGSSResult{{token: []byte("token"), continueNeeded: false}},
	})
	challenge := base64.RawStdEncoding.EncodeToString([]byte("server-token"))
	base := &recordingRoundTripper{
		responses: []*http.Response{
			newUnauthorizedResponseWithEncodedToken(io.NopCloser(strings.NewReader("challenge")), challenge),
			newOKResponse("ok"),
		},
	}

	req, err := http.NewRequest(http.MethodGet, "http://example.test/resource", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}

	resp, err := (&Transport{Base: base}).RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	resp.Body.Close()

	wantCalls := []gssCall{
		{targetSPN: "HTTP/example.test", inputToken: []byte("server-token")},
	}
	if !slices.EqualFunc(*restore.calls, wantCalls, equalGSSCall) {
		t.Fatalf("unexpected GSS calls: %#v", *restore.calls)
	}
}

func TestTransportReturnsUnauthorizedWhenGSSCompletesButServerRejects(t *testing.T) {
	restore := stubGSSClient(t, fakeGSSClient{
		steps: []fakeGSSResult{{token: []byte("token"), continueNeeded: false}},
	})
	body := newTrackingBody("rejected")
	base := &recordingRoundTripper{
		responses: []*http.Response{
			newUnauthorizedResponse(io.NopCloser(strings.NewReader("challenge"))),
			newUnauthorizedResponseWithToken(body, []byte("server-token")),
		},
	}

	req, err := http.NewRequest(http.MethodGet, "http://example.test/resource", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}

	resp, err := (&Transport{Base: base}).RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 response, got %d", resp.StatusCode)
	}
	if len(base.requests) != 2 {
		t.Fatalf("expected 2 requests, got %d", len(base.requests))
	}
	if restore.client.closeCalls != 1 {
		t.Fatalf("expected client.Close to be called once, got %d", restore.client.closeCalls)
	}
	if body.closed {
		t.Fatal("expected returned 401 body to remain open for caller")
	}
}

func TestTransportReturnsInitSecurityContextErrorAndClosesClient(t *testing.T) {
	expected := errors.New("boom")
	restore := stubGSSClient(t, fakeGSSClient{err: expected})

	base := &recordingRoundTripper{
		responses: []*http.Response{
			newUnauthorizedResponse(io.NopCloser(strings.NewReader("challenge"))),
		},
	}

	req, err := http.NewRequest(http.MethodGet, "http://example.test/resource", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}

	_, err = (&Transport{Base: base}).RoundTrip(req)
	if !errors.Is(err, expected) {
		t.Fatalf("expected wrapped init error, got %v", err)
	}
	if restore.client.closeCalls != 1 {
		t.Fatalf("expected client.Close to be called once, got %d", restore.client.closeCalls)
	}
}

func TestTransportClosesBodyWhenGSSClientInitFails(t *testing.T) {
	previous := newGSSClient
	body := newTrackingBody("challenge")
	newGSSClient = func() (gssClient, error) {
		return nil, errors.New("framework not found")
	}
	t.Cleanup(func() {
		newGSSClient = previous
	})

	base := &recordingRoundTripper{
		responses: []*http.Response{
			newUnauthorizedResponse(body),
		},
	}

	req, err := http.NewRequest(http.MethodGet, "http://example.test/resource", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}

	_, err = (&Transport{Base: base}).RoundTrip(req)
	if err == nil {
		t.Fatal("expected GSS client init error")
	}
	if !body.drained {
		t.Fatal("expected 401 body to be drained on GSS client init failure")
	}
	if !body.closed {
		t.Fatal("expected 401 body to be closed on GSS client init failure")
	}
	if body.closeCount != 1 {
		t.Fatalf("expected 401 body to be closed once, got %d", body.closeCount)
	}
}

func TestDrainAndCloseResponseReachesEOFAtLimit(t *testing.T) {
	body := &countingBody{remaining: maxDrainBytes}

	drainAndCloseResponse(&http.Response{Body: body})

	if !body.closed {
		t.Fatal("expected body to be closed")
	}
	if !body.eofSeen {
		t.Fatal("expected exact-limit body to be read to EOF")
	}
	if body.readBytes != maxDrainBytes {
		t.Fatalf("expected %d bytes to be discarded, got %d", maxDrainBytes, body.readBytes)
	}
	if body.remaining != 0 {
		t.Fatalf("expected no bytes to remain unread, got %d", body.remaining)
	}
}

func TestDrainAndCloseResponseLimitsOversizedDiscard(t *testing.T) {
	body := &countingBody{remaining: maxDrainBytes + 1024}

	drainAndCloseResponse(&http.Response{Body: body})

	if !body.closed {
		t.Fatal("expected body to be closed")
	}
	if body.eofSeen {
		t.Fatal("expected oversized body not to be read to EOF")
	}
	if body.readBytes != maxDrainBytes+1 {
		t.Fatalf("expected %d bytes to be discarded, got %d", maxDrainBytes+1, body.readBytes)
	}
	if body.remaining != 1023 {
		t.Fatalf("expected 1023 bytes to remain unread, got %d", body.remaining)
	}
}

func TestTransportReturnsTooManyNegotiateRounds(t *testing.T) {
	steps := make([]fakeGSSResult, maxNegotiationRounds)
	responses := make([]*http.Response, maxNegotiationRounds+1)
	responses[0] = newUnauthorizedResponse(io.NopCloser(strings.NewReader("challenge0")))
	for i := range steps {
		steps[i] = fakeGSSResult{token: []byte("token"), continueNeeded: true}
		if i > 0 {
			responses[i] = newUnauthorizedResponseWithToken(
				io.NopCloser(strings.NewReader("challenge")),
				[]byte("server-token"),
			)
		}
	}
	finalBody := newTrackingBody("challenge")
	responses[maxNegotiationRounds] = newUnauthorizedResponseWithToken(finalBody, []byte("server-token"))

	restore := stubGSSClient(t, fakeGSSClient{steps: steps})
	base := &recordingRoundTripper{responses: responses}

	req, err := http.NewRequest(http.MethodGet, "http://example.test/resource", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}

	_, err = (&Transport{Base: base}).RoundTrip(req)
	if !errors.Is(err, errTooManyNegotiateRounds) {
		t.Fatalf("expected errTooManyNegotiateRounds, got %v", err)
	}
	if restore.client.closeCalls != 1 {
		t.Fatalf("expected client.Close to be called once, got %d", restore.client.closeCalls)
	}
	if !finalBody.drained {
		t.Fatal("expected final 401 body to be drained")
	}
	if !finalBody.closed {
		t.Fatal("expected final 401 body to be closed")
	}
	if finalBody.closeCount != 1 {
		t.Fatalf("expected final 401 body to be closed once, got %d", finalBody.closeCount)
	}
}

func TestTransportClosesBodyWhenNegotiateChallengeIsInvalid(t *testing.T) {
	body := newTrackingBody("challenge")
	base := &recordingRoundTripper{
		responses: []*http.Response{
			newUnauthorizedResponseWithEncodedToken(body, "%%%invalid%%%"),
		},
	}

	req, err := http.NewRequest(http.MethodGet, "http://example.test/resource", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}

	_, err = (&Transport{Base: base}).RoundTrip(req)
	if err == nil {
		t.Fatal("expected invalid Negotiate challenge error")
	}
	if !strings.Contains(err.Error(), `%%%invalid%%%`) {
		t.Fatalf("expected error to include original token, got %v", err)
	}
	if !body.drained {
		t.Fatal("expected invalid challenge body to be drained")
	}
	if !body.closed {
		t.Fatal("expected invalid challenge body to be closed")
	}
	if body.closeCount != 1 {
		t.Fatalf("expected invalid challenge body to be closed once, got %d", body.closeCount)
	}
}

func TestTransportClosesBodyWhenRetryChallengeIsInvalid(t *testing.T) {
	restore := stubGSSClient(t, fakeGSSClient{
		steps: []fakeGSSResult{{token: []byte("token"), continueNeeded: true}},
	})
	finalBody := newTrackingBody("challenge")
	base := &recordingRoundTripper{
		responses: []*http.Response{
			newUnauthorizedResponse(io.NopCloser(strings.NewReader("challenge"))),
			newUnauthorizedResponseWithEncodedToken(finalBody, "%%%invalid%%%"),
		},
	}

	req, err := http.NewRequest(http.MethodGet, "http://example.test/resource", nil)
	if err != nil {
		t.Fatalf("http.NewRequest: %v", err)
	}

	_, err = (&Transport{Base: base}).RoundTrip(req)
	if err == nil {
		t.Fatal("expected invalid retry challenge error")
	}
	if restore.client.closeCalls != 1 {
		t.Fatalf("expected client.Close to be called once, got %d", restore.client.closeCalls)
	}
	if !finalBody.drained {
		t.Fatal("expected invalid retry challenge body to be drained")
	}
	if !finalBody.closed {
		t.Fatal("expected invalid retry challenge body to be closed")
	}
	if finalBody.closeCount != 1 {
		t.Fatalf("expected invalid retry challenge body to be closed once, got %d", finalBody.closeCount)
	}
}

type fakeGSSClient struct {
	token          []byte
	continueNeeded bool
	err            error
	steps          []fakeGSSResult
	calls          *[]gssCall
	closeCalls     int
}

func (f *fakeGSSClient) InitSecurityContext(targetSPN string, inputToken []byte) ([]byte, bool, error) {
	if f.calls != nil {
		*f.calls = append(*f.calls, gssCall{targetSPN: targetSPN, inputToken: bytes.Clone(inputToken)})
	}
	if len(f.steps) > 0 {
		step := f.steps[0]
		f.steps = f.steps[1:]
		return step.token, step.continueNeeded, step.err
	}
	return f.token, f.continueNeeded, f.err
}

func (f *fakeGSSClient) Close() error {
	f.closeCalls++
	return nil
}

type gssStubHandle struct {
	calls  *[]gssCall
	client *fakeGSSClient
}

func stubGSSClient(t *testing.T, client fakeGSSClient) gssStubHandle {
	t.Helper()
	previous := newGSSClient
	client.calls = &[]gssCall{}
	newGSSClient = func() (gssClient, error) {
		return &client, nil
	}
	t.Cleanup(func() {
		newGSSClient = previous
	})
	return gssStubHandle{
		calls:  client.calls,
		client: &client,
	}
}

type recordingRoundTripper struct {
	requests  []*http.Request
	bodies    []string
	responses []*http.Response
}

type closeIdleRecordingRoundTripper struct {
	closeIdleCalls int
}

func (r *closeIdleRecordingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return nil, errors.New("unexpected RoundTrip call")
}

func (r *closeIdleRecordingRoundTripper) CloseIdleConnections() {
	r.closeIdleCalls++
}

func (r *recordingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	r.requests = append(r.requests, req)
	if req.Body != nil {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		r.bodies = append(r.bodies, string(body))
		req.Body.Close()
	} else {
		r.bodies = append(r.bodies, "")
	}

	if len(r.responses) == 0 {
		panic("recordingRoundTripper: no more responses (check test setup)")
	}
	resp := r.responses[0]
	r.responses = r.responses[1:]
	return resp, nil
}

type trackingBody struct {
	reader     *bytes.Reader
	closed     bool
	drained    bool
	closeCount int
}

type countingBody struct {
	remaining int64
	readBytes int64
	closed    bool
	eofSeen   bool
}

func newTrackingBody(body string) *trackingBody {
	return &trackingBody{reader: bytes.NewReader([]byte(body))}
}

func (b *trackingBody) Read(p []byte) (int, error) {
	n, err := b.reader.Read(p)
	if err == io.EOF {
		b.drained = true
	}
	return n, err
}

func (b *trackingBody) Close() error {
	b.closed = true
	b.closeCount++
	return nil
}

func (b *countingBody) Read(p []byte) (int, error) {
	if b.remaining == 0 {
		b.eofSeen = true
		return 0, io.EOF
	}
	n := int64(len(p))
	if n > b.remaining {
		n = b.remaining
	}
	for i := range p[:int(n)] {
		p[i] = 'x'
	}
	b.remaining -= n
	b.readBytes += n
	return int(n), nil
}

func (b *countingBody) Close() error {
	b.closed = true
	return nil
}

func newUnauthorizedResponse(body io.ReadCloser) *http.Response {
	header := make(http.Header)
	header.Set("WWW-Authenticate", "Negotiate")
	return newResponse(http.StatusUnauthorized, body, header)
}

func newUnauthorizedResponseWithToken(body io.ReadCloser, token []byte) *http.Response {
	header := make(http.Header)
	header.Set("WWW-Authenticate", "Negotiate "+encodeBase64(token))
	return newResponse(http.StatusUnauthorized, body, header)
}

func newUnauthorizedResponseWithEncodedToken(body io.ReadCloser, token string) *http.Response {
	header := make(http.Header)
	header.Set("WWW-Authenticate", "Negotiate "+token)
	return newResponse(http.StatusUnauthorized, body, header)
}

func newOKResponse(body string) *http.Response {
	return newResponse(http.StatusOK, io.NopCloser(strings.NewReader(body)), make(http.Header))
}

func newResponse(status int, body io.ReadCloser, header http.Header) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     header,
		Body:       body,
	}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	return parsed
}

type fakeGSSResult struct {
	token          []byte
	continueNeeded bool
	err            error
}

type gssCall struct {
	targetSPN  string
	inputToken []byte
}

func equalGSSCall(a, b gssCall) bool {
	return a.targetSPN == b.targetSPN && bytes.Equal(a.inputToken, b.inputToken)
}

func encodeBase64(token []byte) string {
	return base64.StdEncoding.EncodeToString(token)
}
