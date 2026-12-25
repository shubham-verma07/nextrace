// Package client is the agent's HTTPS client for the NexTrace agent API (protocol v1).
// Agents only make outbound requests; nothing listens on the endpoint.
package client

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// APIError is a non-2xx answer.
type APIError struct {
	Status  int
	Detail  string
	Revoked bool
}

func (e *APIError) Error() string { return fmt.Sprintf("server answered %d: %s", e.Status, e.Detail) }

// Retryable reports whether the request may succeed later (server/network trouble, rate limits).
func (e *APIError) Retryable() bool { return e.Status >= 500 || e.Status == 429 || e.Status == 408 }

// Client talks to one NexTrace server.
type Client struct {
	base       *url.URL
	http       *http.Client
	AgentUUID  string
	Credential string
	UserAgent  string
}

// Options configure transport security.
type Options struct {
	CAFile    string // extra CA bundle (self-signed or internal CA)
	PinSHA256 string // optional SHA-256 of the server certificate's public key (SPKI), hex
	AllowHTTP bool   // development only: allow http:// (credentials travel in clear text)
}

// New validates the server URL and builds a TLS 1.2+ client.
func New(server string, o Options) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(server, "/"))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid server URL %q", server)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && o.AllowHTTP) {
		return nil, errors.New("the server URL must use https:// (use --allow-insecure-http only for local development)")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if o.CAFile != "" {
		pem, err := os.ReadFile(o.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("CA file contains no PEM certificates")
		}
		tlsCfg.RootCAs = pool
	}
	if pin := strings.ToLower(strings.ReplaceAll(o.PinSHA256, ":", "")); pin != "" {
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			for _, c := range cs.PeerCertificates {
				sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
				if hex.EncodeToString(sum[:]) == pin {
					return nil
				}
			}
			return errors.New("server certificate does not match the pinned public key")
		}
	}
	tr := &http.Transport{TLSClientConfig: tlsCfg, Proxy: http.ProxyFromEnvironment, MaxIdleConns: 2, IdleConnTimeout: 90 * time.Second,
		TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 30 * time.Second}
	return &Client{base: u, http: &http.Client{Transport: tr, Timeout: 60 * time.Second}}, nil
}

// Do sends a JSON request and decodes a JSON answer into out (may be nil).
func (c *Client) Do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base.String()+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	if c.AgentUUID != "" && c.Credential != "" {
		req.Header.Set("X-NexTrace-Agent", c.AgentUUID)
		req.Header.Set("Authorization", "Bearer "+c.Credential)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Detail  any  `json:"detail"`
			Revoked bool `json:"revoked"`
		}
		_ = json.Unmarshal(data, &e)
		return &APIError{Status: resp.StatusCode, Detail: fmt.Sprint(e.Detail), Revoked: e.Revoked}
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

// Download fetches a release file to w (bounded size).
func (c *Client) Download(path string, w io.Writer, max int64) error {
	req, _ := http.NewRequest("GET", c.base.String()+path, nil)
	req.Header.Set("X-NexTrace-Agent", c.AgentUUID)
	req.Header.Set("Authorization", "Bearer "+c.Credential)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return &APIError{Status: resp.StatusCode, Detail: "download failed"}
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, max+1))
	if n > max {
		return errors.New("download larger than allowed")
	}
	return err
}
