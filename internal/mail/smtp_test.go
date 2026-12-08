package mail

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestSMTPImplicitTLSBeginsBeforeServerGreeting(t *testing.T) {
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	deadline := time.Now().Add(5 * time.Second)
	if err := listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}

	transport, err := NewSMTPTransport(SMTPConfig{
		Host:        "127.0.0.1",
		Port:        listener.Addr().(*net.TCPAddr).Port,
		ImplicitTLS: true,
		From:        "accounts@example.test",
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- transport.Send(ctx, "recipient@example.test", "Verify your email", "Disposable test")
	}()

	conn, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	var header [5]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		t.Fatal(err)
	}
	if header[0] != 22 || header[1] != 3 {
		t.Fatalf("expected a TLS handshake record before the SMTP greeting, got % x", header)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("mail delivery succeeded without a verified TLS connection")
		}
	case <-ctx.Done():
		t.Fatal("mail delivery did not return after the TLS connection closed")
	}
}
