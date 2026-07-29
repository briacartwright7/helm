package registry

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/containerd/containerd/remotes"
	"github.com/containerd/containerd/remotes/docker"
	"github.com/pkg/errors"
	"oras.land/oras-go/pkg/content"
	"oras.land/oras-go/pkg/oras"
)

// Client manages registry operations.
type Client struct {
	debug bool
	out   io.Writer
	resolver remotes.Resolver
}

// ClientOption is a function that configures a Client.
type ClientOption func(*Client)

// authTransport wraps an http.RoundTripper to synchronize token refresh operations.
type authTransport struct {
	mu        sync.Mutex
	transport http.RoundTripper
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Clone the request to avoid mutating the original request headers concurrently
	reqClone := req.Clone(req.Context())
	resp, err := t.transport.RoundTrip(reqClone)
	if err != nil {
		return nil, err
	}

	// If unauthorized, synchronize and retry the request
	if resp.StatusCode == http.StatusUnauthorized {
		t.mu.Lock()
		defer t.mu.Unlock()

		// Close the previous response body
		resp.Body.Close()

		// Retry the request with the potentially updated token/credentials
		retryReq := req.Clone(req.Context())
		return t.transport.RoundTrip(retryReq)
	}

	return resp, nil
}

// NewClient creates a new registry client.
func NewClient(opts ...ClientOption) (*Client, error) {
	c := &Client{
		out: os.Stdout,
	}
	for _, opt := range opts {
		opt(c)
	}

	tlsConfig := &tls.Config{
		InsecureSkipVerify: false,
	}

	baseTransport := &http.Transport{
		TLSClientConfig: tlsConfig,
		Proxy:           http.ProxyFromEnvironment,
	}

	httpClient := &http.Client{
		Transport: &authTransport{
			transport: baseTransport,
		},
	}

	resolverOpts := docker.ResolverOptions{
		Client: httpClient,
	}

	c.resolver = docker.NewResolver(resolverOpts)
	return c, nil
}
