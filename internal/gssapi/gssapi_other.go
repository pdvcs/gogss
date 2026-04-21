//go:build !darwin

package gssapi

import "errors"

var ErrNotImplemented = errors.New("gssapi: not implemented on this platform")

type Client struct{}

func NewClient() (*Client, error) {
	return nil, ErrNotImplemented
}

func (c *Client) InitSecurityContext(targetSPN string, inputToken []byte) ([]byte, bool, error) {
	return nil, false, ErrNotImplemented
}

func (c *Client) Close() error {
	return nil
}
