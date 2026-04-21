//go:build !darwin

package gssapi

import (
	"errors"
	"runtime"
	"testing"
)

func TestNonDarwinError(t *testing.T) {
	_, err := NewClient()
	if !errors.Is(err, ErrNotImplemented) {
		t.Errorf("Expected ErrNotImplemented on %s, got %v", runtime.GOOS, err)
	}
}
