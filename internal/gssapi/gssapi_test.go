//go:build darwin

package gssapi

import (
	"errors"
	"testing"
	"unsafe"
)

func TestGSSAPICompatibility(t *testing.T) {
	// 1. Verify Initialization and Symbol Loading
	err := initGSS()
	if err != nil {
		t.Fatalf("Failed to initialize GSS-API: %v", err)
	}

	// Check if all essential symbols are loaded
	if _gss_import_name == nil {
		t.Error("gss_import_name symbol not loaded")
	}
	if _gss_init_sec_context == nil {
		t.Error("gss_init_sec_context symbol not loaded")
	}
	if _gss_delete_sec_context == nil {
		t.Error("gss_delete_sec_context symbol not loaded")
	}
	if _gss_release_name == nil {
		t.Error("gss_release_name symbol not loaded")
	}
	if _gss_release_buffer == nil {
		t.Error("gss_release_buffer symbol not loaded")
	}
	if _gss_display_status == nil {
		t.Error("gss_display_status symbol not loaded")
	}

	// Verify that the OID for host-based services was resolved
	if oidHostbasedService == nil {
		t.Log("GSS_C_NT_HOSTBASED_SERVICE OID not resolved (optional on macOS)")
	}
}

func TestInitSecurityContext_DryRun(t *testing.T) {
	client, err := NewClient()
	if err != nil {
		t.Fatalf("Failed to create GSS client: %v", err)
	}
	defer client.Close()

	// Use a dummy SPN. We expect this to either fail with a GSS error
	// (like "Local error" or "No credentials") or succeed if the user has
	// a very permissive Kerberos setup, but it SHOULD NOT crash.
	token, _, err := client.InitSecurityContext("HTTP/localhost.invalid", nil)

	// We don't necessarily expect success here (since we don't have a KDC),
	// but we want to ensure the plumbing works.
	if err != nil {
		t.Logf("InitSecurityContext failed as expected (or due to environment): %v", err)
		// Verify it's a GSS error type
		var gssErr *Error
		if !errors.As(err, &gssErr) {
			t.Errorf("Expected GSS error type (errors.As), got %T: %v", err, err)
		}
	} else {
		t.Logf("Unexpectedly got a token for dummy SPN (length: %d)", len(token))
	}
}

func TestInitSecurityContext_ReleasesOutputBufferOnError(t *testing.T) {
	previousImportName := _gss_import_name
	previousInitSecContext := _gss_init_sec_context
	previousReleaseName := _gss_release_name
	previousReleaseBuffer := _gss_release_buffer
	previousOID := oidHostbasedService
	t.Cleanup(func() {
		_gss_import_name = previousImportName
		_gss_init_sec_context = previousInitSecContext
		_gss_release_name = previousReleaseName
		_gss_release_buffer = previousReleaseBuffer
		oidHostbasedService = previousOID
	})

	var released bool
	var nameReleased bool
	output := []byte("fail")
	_gss_import_name = func(minorStatus *uint32, inputNameBuffer *gssBufferDesc, inputNameType *gssOIDDesc, outputName *uintptr) uint32 {
		*outputName = 1
		return GSS_S_COMPLETE
	}
	_gss_init_sec_context = func(minorStatus *uint32, claimantCredHandle uintptr, contextHandle *uintptr, targetName uintptr, mechType *gssOIDDesc, reqFlags uint32, timeReq uint32, inputChanBindings uintptr, inputToken *gssBufferDesc, actualMechType **gssOIDDesc, outputToken *gssBufferDesc, retFlags *uint32, timeRec *uint32) uint32 {
		outputToken.length = 4
		outputToken.value = unsafe.Pointer(&output[0])
		*minorStatus = 1234
		return 13 << 16
	}
	_gss_release_name = func(minorStatus *uint32, inputName *uintptr) uint32 {
		nameReleased = true
		*inputName = 0
		return GSS_S_COMPLETE
	}
	_gss_release_buffer = func(minorStatus *uint32, buffer *gssBufferDesc) uint32 {
		released = true
		buffer.length = 0
		buffer.value = nil
		return GSS_S_COMPLETE
	}
	oidHostbasedService = &gssOIDDesc{}

	client := &Client{}
	_, _, err := client.InitSecurityContext("HTTP/localhost.invalid", nil)
	if err == nil {
		t.Fatal("expected gss_init_sec_context error")
	}
	if !released {
		t.Fatal("expected output buffer to be released on error")
	}
	if !nameReleased {
		t.Fatal("expected target name to be released on error")
	}
}

func TestInitSecurityContext_UsesHTTPNegotiateFlags(t *testing.T) {
	previousImportName := _gss_import_name
	previousInitSecContext := _gss_init_sec_context
	previousReleaseName := _gss_release_name
	previousReleaseBuffer := _gss_release_buffer
	previousOID := oidHostbasedService
	t.Cleanup(func() {
		_gss_import_name = previousImportName
		_gss_init_sec_context = previousInitSecContext
		_gss_release_name = previousReleaseName
		_gss_release_buffer = previousReleaseBuffer
		oidHostbasedService = previousOID
	})

	var gotReqFlags uint32
	output := []byte("ok")
	_gss_import_name = func(minorStatus *uint32, inputNameBuffer *gssBufferDesc, inputNameType *gssOIDDesc, outputName *uintptr) uint32 {
		*outputName = 1
		return GSS_S_COMPLETE
	}
	_gss_init_sec_context = func(minorStatus *uint32, claimantCredHandle uintptr, contextHandle *uintptr, targetName uintptr, mechType *gssOIDDesc, reqFlags uint32, timeReq uint32, inputChanBindings uintptr, inputToken *gssBufferDesc, actualMechType **gssOIDDesc, outputToken *gssBufferDesc, retFlags *uint32, timeRec *uint32) uint32 {
		gotReqFlags = reqFlags
		outputToken.length = uintptr(len(output))
		outputToken.value = unsafe.Pointer(&output[0])
		return GSS_S_COMPLETE
	}
	_gss_release_name = func(minorStatus *uint32, inputName *uintptr) uint32 {
		*inputName = 0
		return GSS_S_COMPLETE
	}
	_gss_release_buffer = func(minorStatus *uint32, buffer *gssBufferDesc) uint32 {
		buffer.length = 0
		buffer.value = nil
		return GSS_S_COMPLETE
	}
	oidHostbasedService = &gssOIDDesc{}

	client := &Client{}
	if _, _, err := client.InitSecurityContext("HTTP/localhost.invalid", nil); err != nil {
		t.Fatalf("InitSecurityContext: %v", err)
	}
	if gotReqFlags != initSecContextReqFlags {
		t.Fatalf("unexpected reqFlags: got %#x want %#x", gotReqFlags, initSecContextReqFlags)
	}
}

func TestDisplayStatusJoinsMultipartMessages(t *testing.T) {
	previousDisplayStatus := _gss_display_status
	previousReleaseBuffer := _gss_release_buffer
	t.Cleanup(func() {
		_gss_display_status = previousDisplayStatus
		_gss_release_buffer = previousReleaseBuffer
	})

	var releaseCalls int
	first := []byte("first")
	second := []byte("second")
	_gss_display_status = func(minorStatus *uint32, statusValue uint32, statusType int, mechType *gssOIDDesc, messageContext *uint32, statusString *gssBufferDesc) uint32 {
		switch *messageContext {
		case 0:
			statusString.length = uintptr(len(first))
			statusString.value = unsafe.Pointer(&first[0])
			*messageContext = 1
		case 1:
			statusString.length = uintptr(len(second))
			statusString.value = unsafe.Pointer(&second[0])
			*messageContext = 0
		default:
			t.Fatalf("unexpected message context: %d", *messageContext)
		}
		return GSS_S_COMPLETE
	}
	_gss_release_buffer = func(minorStatus *uint32, buffer *gssBufferDesc) uint32 {
		releaseCalls++
		buffer.length = 0
		buffer.value = nil
		return GSS_S_COMPLETE
	}

	if got := displayStatus(1, 1); got != "first; second" {
		t.Fatalf("unexpected displayStatus output: %q", got)
	}
	if releaseCalls != 2 {
		t.Fatalf("expected 2 release calls, got %d", releaseCalls)
	}
}

func TestDisplayStatusStopsAfterIterationCap(t *testing.T) {
	previousDisplayStatus := _gss_display_status
	previousReleaseBuffer := _gss_release_buffer
	t.Cleanup(func() {
		_gss_display_status = previousDisplayStatus
		_gss_release_buffer = previousReleaseBuffer
	})

	message := []byte("loop")
	var releaseCalls int
	_gss_display_status = func(minorStatus *uint32, statusValue uint32, statusType int, mechType *gssOIDDesc, messageContext *uint32, statusString *gssBufferDesc) uint32 {
		statusString.length = uintptr(len(message))
		statusString.value = unsafe.Pointer(&message[0])
		*messageContext = 1
		return GSS_S_COMPLETE
	}
	_gss_release_buffer = func(minorStatus *uint32, buffer *gssBufferDesc) uint32 {
		releaseCalls++
		buffer.length = 0
		buffer.value = nil
		return GSS_S_COMPLETE
	}

	got := displayStatus(1, 1)
	if got == "" {
		t.Fatal("expected displayStatus output")
	}
	if releaseCalls != 32 {
		t.Fatalf("expected 32 release calls, got %d", releaseCalls)
	}
}

func TestDisplayStatusReleasesBufferOnDisplayError(t *testing.T) {
	previousDisplayStatus := _gss_display_status
	previousReleaseBuffer := _gss_release_buffer
	t.Cleanup(func() {
		_gss_display_status = previousDisplayStatus
		_gss_release_buffer = previousReleaseBuffer
	})

	var releaseCalls int
	message := []byte("partial")
	_gss_display_status = func(minorStatus *uint32, statusValue uint32, statusType int, mechType *gssOIDDesc, messageContext *uint32, statusString *gssBufferDesc) uint32 {
		statusString.length = uintptr(len(message))
		statusString.value = unsafe.Pointer(&message[0])
		return 13 << 16
	}
	_gss_release_buffer = func(minorStatus *uint32, buffer *gssBufferDesc) uint32 {
		releaseCalls++
		buffer.length = 0
		buffer.value = nil
		return GSS_S_COMPLETE
	}

	if got := displayStatus(1, 1); got != "status 1" {
		t.Fatalf("unexpected displayStatus output: %q", got)
	}
	if releaseCalls != 1 {
		t.Fatalf("expected 1 release call, got %d", releaseCalls)
	}
}

func TestCloseZerosContextAfterDeleteFailure(t *testing.T) {
	previousDeleteSecContext := _gss_delete_sec_context
	t.Cleanup(func() {
		_gss_delete_sec_context = previousDeleteSecContext
	})

	var calls int
	_gss_delete_sec_context = func(minorStatus *uint32, contextHandle *uintptr, outputToken *gssBufferDesc) uint32 {
		calls++
		*minorStatus = 99
		return 13 << 16
	}

	client := &Client{ctx: 123}
	err := client.Close()
	if err == nil {
		t.Fatal("expected close error")
	}
	if calls != 1 {
		t.Fatalf("expected 1 delete call, got %d", calls)
	}
	if client.ctx != 0 {
		t.Fatalf("expected client context to be zeroed, got %d", client.ctx)
	}

	if err := client.Close(); err != nil {
		t.Fatalf("expected second close to be a no-op, got %v", err)
	}
	if calls != 1 {
		t.Fatalf("expected second close not to delete again, got %d calls", calls)
	}
}
