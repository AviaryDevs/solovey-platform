package proxyhttp_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/AviaryDevs/solovey-platform/network/proxyhttp"
)

func TestHTTPClientUsesHTTPProxySettings(t *testing.T) {
	for _, scheme := range []string{"http", "https"} {
		t.Run(scheme, func(t *testing.T) {
			proxyURL := scheme + "://192.0.2.42:8080"
			client, err := proxyhttp.NewHTTPClient(proxyhttp.Config{
				URL:      proxyURL,
				Username: "proxy-user",
				Password: "proxy-pass",
			}, func(raw string) error {
				if raw != proxyURL {
					t.Fatalf("policy saw a different URL: %q", raw)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			transport, ok := client.Transport.(*http.Transport)
			if !ok || transport.Proxy == nil || client.Timeout != 10*time.Second {
				t.Fatalf("unexpected proxy client: %#v", client)
			}
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://example.com", nil)
			if err != nil {
				t.Fatal(err)
			}
			proxy, err := transport.Proxy(req)
			if err != nil {
				t.Fatal(err)
			}
			if proxy.Scheme != scheme || proxy.Host != "192.0.2.42:8080" {
				t.Fatalf("unexpected proxy address: %s %s", proxy.Scheme, proxy.Host)
			}
			if password, _ := proxy.User.Password(); proxy.User.Username() != "proxy-user" || password != "proxy-pass" {
				t.Fatal("separate proxy credentials were not applied")
			}
		})
	}
}

func TestHTTPClientRequiresPolicyForExplicitProxy(t *testing.T) {
	cfg := proxyhttp.Config{URL: ":invalid proxy URL"}
	if client, err := proxyhttp.NewHTTPClient(cfg, nil); client != nil || err == nil {
		t.Fatalf("missing policy accepted: client=%v err=%v", client, err)
	}
	denied := errors.New("denied by consumer policy")
	if client, err := proxyhttp.NewHTTPClient(cfg, func(string) error { return denied }); client != nil || !errors.Is(err, denied) {
		t.Fatalf("policy rejection was not returned before URL parsing: client=%v err=%v", client, err)
	}
	if client, err := proxyhttp.NewHTTPClient(proxyhttp.Config{}, nil); err != nil || client == nil || client.Timeout != 10*time.Second || client.Transport != nil {
		t.Fatalf("direct client changed: client=%#v err=%v", client, err)
	}
}

func TestHTTPClientAcceptsSOCKS5Proxy(t *testing.T) {
	client, err := proxyhttp.NewHTTPClient(proxyhttp.Config{URL: "socks5://192.0.2.42:1080"}, func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if transport, ok := client.Transport.(*http.Transport); !ok || transport.DialContext == nil || client.Timeout != 10*time.Second {
		t.Fatalf("expected SOCKS5 transport with bounded dial: %#v", client)
	}
}

func TestSOCKS5DialReturnsOnContextCancel(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan struct{})
	stop := make(chan struct{})
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		close(accepted)
		<-stop
	}()
	t.Cleanup(func() {
		close(stop)
		select {
		case <-serverDone:
		case <-time.After(time.Second):
			t.Error("slow SOCKS5 fixture did not exit")
		}
	})
	endpoint := "socks5://" + listener.Addr().String()
	client, err := proxyhttp.NewHTTPClient(proxyhttp.Config{URL: endpoint}, func(raw string) error {
		if raw != endpoint {
			return errors.New("not the loopback fixture")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dialed := make(chan error, 1)
	go func() {
		conn, err := client.Transport.(*http.Transport).DialContext(ctx, "tcp", "example.com:443")
		if conn != nil {
			_ = conn.Close()
		}
		dialed <- err
	}()
	select {
	case <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("SOCKS5 fixture did not accept a connection")
	}
	cancel()
	select {
	case err := <-dialed:
		// x/net may complete a pending socket read with a timeout after
		// cancellation sets its deadline, rather than wrapping context.Canceled.
		var timedOut net.Error
		if !errors.Is(err, context.Canceled) && !(errors.As(err, &timedOut) && timedOut.Timeout()) {
			t.Fatalf("slow SOCKS5 dial did not return cancellation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("slow SOCKS5 dial ignored cancellation")
	}
}
