//go:build darwin

package gssapi

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
)

const (
	gssFrameworkPath = "/System/Library/Frameworks/GSS.framework/GSS"
)

// GSS-API status codes (Major)
const (
	GSS_S_COMPLETE        = 0
	GSS_S_CONTINUE_NEEDED = 1
)

// Additional GSS major status codes kept here as reference material:
// GSS_S_BAD_NAME   = 2 << 16
// GSS_S_BAD_MECH   = 3 << 16
// GSS_S_BAD_STATUS = 4 << 16
// GSS_S_BAD_SIG    = 5 << 16
// GSS_S_FAILURE    = 13 << 16

// GSS-API request flags
const (
	GSS_C_MUTUAL_FLAG   = 2
	GSS_C_SEQUENCE_FLAG = 8
)

// Additional GSS request flags kept here as reference material:
// GSS_C_DELEG_FLAG      = 1
// GSS_C_REPLAY_FLAG     = 4
// GSS_C_CONF_FLAG       = 16
// GSS_C_INTEG_FLAG      = 32
// GSS_C_ANON_FLAG       = 64
// GSS_C_PROT_READY_FLAG = 128
// GSS_C_TRANS_FLAG      = 256

const initSecContextReqFlags = GSS_C_MUTUAL_FLAG | GSS_C_SEQUENCE_FLAG

type gssBufferDesc struct {
	length uintptr
	value  unsafe.Pointer
}

type gssOIDDesc struct {
	length   uint32
	elements unsafe.Pointer
}

var (
	gssLibOnce sync.Once
	gssLibErr  error

	_gss_import_name        func(minorStatus *uint32, inputNameBuffer *gssBufferDesc, inputNameType *gssOIDDesc, outputName *uintptr) uint32
	_gss_init_sec_context   func(minorStatus *uint32, claimantCredHandle uintptr, contextHandle *uintptr, targetName uintptr, mechType *gssOIDDesc, reqFlags uint32, timeReq uint32, inputChanBindings uintptr, inputToken *gssBufferDesc, actualMechType **gssOIDDesc, outputToken *gssBufferDesc, retFlags *uint32, timeRec *uint32) uint32
	_gss_delete_sec_context func(minorStatus *uint32, contextHandle *uintptr, outputToken *gssBufferDesc) uint32
	_gss_release_name       func(minorStatus *uint32, inputName *uintptr) uint32
	_gss_release_buffer     func(minorStatus *uint32, buffer *gssBufferDesc) uint32
	_gss_display_status     func(minorStatus *uint32, statusValue uint32, statusType int, mechType *gssOIDDesc, messageContext *uint32, statusString *gssBufferDesc) uint32

	oidHostbasedService *gssOIDDesc
)

func initGSS() error {
	gssLibOnce.Do(func() {
		handle, err := purego.Dlopen(gssFrameworkPath, purego.RTLD_NOW|purego.RTLD_GLOBAL)
		if err != nil {
			gssLibErr = fmt.Errorf("gss: dlopen %s: %w", gssFrameworkPath, err)
			return
		}

		purego.RegisterLibFunc(&_gss_import_name, handle, "gss_import_name")
		purego.RegisterLibFunc(&_gss_init_sec_context, handle, "gss_init_sec_context")
		purego.RegisterLibFunc(&_gss_delete_sec_context, handle, "gss_delete_sec_context")
		purego.RegisterLibFunc(&_gss_release_name, handle, "gss_release_name")
		purego.RegisterLibFunc(&_gss_release_buffer, handle, "gss_release_buffer")
		purego.RegisterLibFunc(&_gss_display_status, handle, "gss_display_status")

		// Resolve GSS_C_NT_HOSTBASED_SERVICE (a global gss_OID variable)
		addr, err := purego.Dlsym(handle, "GSS_C_NT_HOSTBASED_SERVICE")
		if err == nil {
			// In GSS-API, GSS_C_NT_HOSTBASED_SERVICE is a gss_OID, which is a pointer to gss_OID_desc.
			// So addr points to a pointer to gss_OID_desc.
			oidHostbasedService = *(**gssOIDDesc)(unsafe.Pointer(addr))
		}
		// oidHostbasedService may remain nil if the symbol cannot be resolved;
		// gss_import_name treats a nil OID as GSS_C_NO_OID (mechanism default),
		// which works correctly with SPNEGO on macOS.
	})
	return gssLibErr
}

// Client is a wrapper around GSS-API.
type Client struct {
	ctx uintptr
}

// NewClient returns a new GSS-API client.
func NewClient() (*Client, error) {
	if err := initGSS(); err != nil {
		return nil, err
	}
	return &Client{}, nil
}

// InitSecurityContext generates a SPNEGO token for the given target SPN.
func (c *Client) InitSecurityContext(targetSPN string, inputToken []byte) ([]byte, bool, error) {
	if targetSPN == "" {
		return nil, false, errors.New("gssapi: target SPN must not be empty")
	}

	var minorStatus uint32
	spnBytes := []byte(targetSPN)
	inputBuffer := gssBufferDesc{
		length: uintptr(len(spnBytes)),
		value:  unsafe.Pointer(&spnBytes[0]),
	}

	var targetName uintptr
	major := _gss_import_name(&minorStatus, &inputBuffer, oidHostbasedService, &targetName)
	runtime.KeepAlive(spnBytes)
	if major != GSS_S_COMPLETE {
		return nil, false, fmt.Errorf("gss_import_name: %w", newGSSError(major, minorStatus))
	}
	defer _gss_release_name(&minorStatus, &targetName)

	var outputBuffer gssBufferDesc
	var retFlags uint32
	var timeRec uint32
	var inputTokenBuffer *gssBufferDesc
	if len(inputToken) > 0 {
		inputTokenBuffer = &gssBufferDesc{
			length: uintptr(len(inputToken)),
			value:  unsafe.Pointer(&inputToken[0]),
		}
	}

	major = _gss_init_sec_context(
		&minorStatus,
		0,          // claimant_cred_handle (default)
		&c.ctx,     // context_handle
		targetName, // target_name
		nil,        // mech_type (default = SPNEGO/Kerberos)
		// HTTP Negotiate only needs authentication context establishment.
		initSecContextReqFlags,
		0,                // time_req (default)
		0,                // input_chan_bindings (none)
		inputTokenBuffer, // input_token (initial or continuation)
		nil,              // actual_mech_type (none)
		&outputBuffer,
		&retFlags,
		&timeRec,
	)
	runtime.KeepAlive(inputToken)

	if major != GSS_S_COMPLETE && major != GSS_S_CONTINUE_NEEDED {
		releaseBuffer(&outputBuffer)
		return nil, false, fmt.Errorf("gss_init_sec_context: %w", newGSSError(major, minorStatus))
	}

	token := make([]byte, outputBuffer.length)
	copy(token, unsafe.Slice((*byte)(outputBuffer.value), outputBuffer.length))
	releaseBuffer(&outputBuffer)

	return token, major == GSS_S_CONTINUE_NEEDED, nil
}

// Close releases the GSS-API context.
func (c *Client) Close() error {
	if c.ctx == 0 {
		return nil
	}

	ctx := c.ctx
	c.ctx = 0
	var minorStatus uint32
	major := _gss_delete_sec_context(&minorStatus, &ctx, nil)
	if major != GSS_S_COMPLETE {
		return fmt.Errorf("gss_delete_sec_context: %w", newGSSError(major, minorStatus))
	}
	return nil
}

func newGSSError(major, minor uint32) *Error {
	return &Error{Major: major, Minor: minor}
}

func releaseBuffer(buffer *gssBufferDesc) {
	if buffer == nil || buffer.value == nil {
		return
	}

	var minorStatus uint32
	_gss_release_buffer(&minorStatus, buffer)
}

// Error represents a GSS-API error.
type Error struct {
	Major, Minor uint32
}

func (e *Error) Error() string {
	majorStr := displayStatus(e.Major, 1) // GSS_C_GSS_CODE
	minorStr := displayStatus(e.Minor, 2) // GSS_C_MECH_CODE
	return fmt.Sprintf("GSS error: major=0x%x (%s), minor=0x%x (%s)", e.Major, majorStr, e.Minor, minorStr)
}

func displayStatus(status uint32, statusType int) string {
	var parts []string
	var minorStatus uint32
	var messageContext uint32

	for range 32 {
		var statusString gssBufferDesc
		major := _gss_display_status(&minorStatus, status, statusType, nil, &messageContext, &statusString)
		if major != GSS_S_COMPLETE {
			releaseBuffer(&statusString)
			break
		}

		res := make([]byte, statusString.length)
		copy(res, unsafe.Slice((*byte)(statusString.value), statusString.length))
		_gss_release_buffer(&minorStatus, &statusString)
		parts = append(parts, string(res))

		if messageContext == 0 {
			break
		}
	}

	if len(parts) == 0 {
		return fmt.Sprintf("status %d", status)
	}
	return strings.Join(parts, "; ")
}
