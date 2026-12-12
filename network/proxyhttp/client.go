// Package proxyhttp builds an HTTP client for a caller-admitted proxy.
package proxyhttp

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"time"

	"golang.org/x/net/proxy"
)

const proxyDialTime = 10 * time.Second

type Config struct {
	URL      string
	Username string
	Password string
}

// NewHTTPClient validates a nonempty proxy URL with the caller's policy before
// parsing credentials or constructing any transport. It does not dial.
func NewHTTPClient(cfg Config, validate func(string) error) (*http.Client, error) {
	if cfg.URL == "" {
		return &http.Client{Timeout: 10 * time.Second}, nil
	}
	if validate == nil {
		return nil, errors.New("proxy URL policy is required")
	}
	if err := validate(cfg.URL); err != nil {
		return nil, err
	}
	parsed, err := url.Parse(cfg.URL)
	if err != nil {
		return nil, err
	}
	if cfg.Username != "" || cfg.Password != "" {
		parsed.User = url.UserPassword(cfg.Username, cfg.Password)
	}
	switch parsed.Scheme {
	case "http", "https":
		return &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				Proxy: http.ProxyURL(parsed),
			},
		}, nil
	case "socks5":
		var auth *proxy.Auth
		username := cfg.Username
		password := cfg.Password
		if parsed.User != nil && username == "" && password == "" {
			username = parsed.User.Username()
			password, _ = parsed.User.Password()
		}
		if username != "" || password != "" {
			auth = &proxy.Auth{User: username, Password: password}
		}
		transport, err := newSOCKS5Transport(parsed.Host, auth)
		if err != nil {
			return nil, err
		}
		return &http.Client{
			Timeout:   10 * time.Second,
			Transport: transport,
		}, nil
	default:
		return nil, errors.New("unsupported proxy scheme")
	}
}

func newSOCKS5Transport(proxyHost string, auth *proxy.Auth) (*http.Transport, error) {
	forward := &net.Dialer{Timeout: proxyDialTime}
	dialer, err := proxy.SOCKS5("tcp", proxyHost, auth, forward)
	if err != nil {
		return nil, err
	}
	contextDialer, ok := dialer.(proxy.ContextDialer)
	if !ok {
		return nil, errors.New("socks5 proxy does not support context dial")
	}
	return &http.Transport{
		DialContext: func(ctx context.Context, network string, address string) (net.Conn, error) {
			dialCtx, cancel := context.WithTimeout(ctx, proxyDialTime)
			defer cancel()
			return contextDialer.DialContext(dialCtx, network, address)
		},
	}, nil
}
