package simplesyslog

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

const host = "127.0.0.1:15140"

const tlsCRT = `-----BEGIN CERTIFICATE-----
MIICJzCCAZACCQCPGY+4vjNV0TANBgkqhkiG9w0BAQUFADBYMQswCQYDVQQGEwJE
RTEPMA0GA1UECAwGSGVzc2VuMRIwEAYDVQQHDAlGcmFua2Z1cnQxEjAQBgNVBAoM
CUNvZGVoYXJkdDEQMA4GA1UEAwwHVGVzdGluZzAeFw0xODA0MjAwNzUwMzZaFw0x
OTA0MjEwNzUwMzZaMFgxCzAJBgNVBAYTAkRFMQ8wDQYDVQQIDAZIZXNzZW4xEjAQ
BgNVBAcMCUZyYW5rZnVydDESMBAGA1UECgwJQ29kZWhhcmR0MRAwDgYDVQQDDAdU
ZXN0aW5nMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDcHWCPUdd4VfxorTjk
5g/97HiAdcVn2kbDEVv2aI9HdSbcC9DC209DoaX4/7+3cEf3TwE5RKu9acf8tDue
W8tAWvKH4wW7hIHiipfhFisuQeLe5NgXGqY+bs+B5+A0C/rKTrGkHu8hpXjFPY2y
rwyYMBPmIm44X53tzsNYzuQakQIDAQABMA0GCSqGSIb3DQEBBQUAA4GBAL5k/7HU
g2+6QcrV2K+2616D0ssgFrKqyG1dTy9w2+jZPQWcVNTRXGDkfdK/JlXzfEQwI/bZ
89GmxswWxoxoMi7ZMPAG2h66vMUwCFTjUGEihgX/qksnzglMTQHlgLGENfQfawy1
G1MpWJaW2ClQGr70dTTFeFJLSOANdAEqkTOC
-----END CERTIFICATE-----`

const tlsKEY = `-----BEGIN RSA PRIVATE KEY-----
MIICXgIBAAKBgQDcHWCPUdd4VfxorTjk5g/97HiAdcVn2kbDEVv2aI9HdSbcC9DC
209DoaX4/7+3cEf3TwE5RKu9acf8tDueW8tAWvKH4wW7hIHiipfhFisuQeLe5NgX
GqY+bs+B5+A0C/rKTrGkHu8hpXjFPY2yrwyYMBPmIm44X53tzsNYzuQakQIDAQAB
AoGBAI8JmCIKcRcF6YysZHh6+JFuBbCU179xHOLOeRBbSiCJhMMh+ntlwNCWTyDM
MW2nTVzsvkLU2TWxdABHryZtSFpJIq69euzRtEN3uFy5qJWGvlE6Tn+ps7XIbPsX
rppeclgV7a2nznrh+v1hfY/hgePyhuDsH0Hh5HB+L/gdb5DxAkEA81IPoy/UZWKg
wIGeGy0mWyb4rmIxJTxOQPHd+2iJaD173eY0PskWuMLHFjyVn2gqHdy88ZDe0Xh9
35SjOw5J7wJBAOeVvye1hnvOdgOHpuurDwvoTy/A+hUhzuzPKyUhNwENHk1d5L8D
w2n+onITuFhRUvJW+ZCn+8BcY2Q0FNUqY38CQQCs7WhhsQ+BkqvuxPAKHneBFtxs
iyqkbQysiXkbQXtOk0viM8ZzzNSSMRPvENXBufUczhGWmUBSnRDQgsHTqd8PAkAv
Wdbz75HHzrcikaH3nco9zQoj4XlAyODeWp2fweLVPDFt8DzNMZ/LFF1ypcWTiU1E
b7Qnd7Fp63oHCv8XdstRAkEA5Lf2nA2rEi5WxvSIea5KUzQp6Ut1aCLjHpdU5Pk7
4IqCgyaC9pPvCkL6rEOthAfh9nnPJp41zMk7jHz5zmRe6g==
-----END RSA PRIVATE KEY-----`

var tlsConfig *tls.Config

var messageRegex = regexp.MustCompile(`<133>[A-Z][a-z]{2} (([0-9]{2})|( [0-9])) [0-9]{2}:[0-9]{2}:[0-9]{2} testing\/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+ foo bar baz`)

func TestNewClient(t *testing.T) {
	testNewClientTCP(t, false)
	testNewClientTCP(t, true)
	testNewClientUDP(t)
	testNewClientHTTP(t)
}

func testNewClientUDP(t *testing.T) {
	t.Logf("testing udp")
	serverAddr, err := net.ResolveUDPAddr("udp", host)
	if err != nil {
		t.Fatalf("could not resolve udp addr: %s", err)
	}
	conn, err := net.ListenUDP("udp", serverAddr)
	if err != nil {
		t.Fatalf("could not listen udp: %s", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(time.Second * 5)); err != nil {
		t.Fatalf("could not set read deadline: %s", err)
	}
	defer func() { _ = conn.Close() }()

	sendErr := make(chan error)
	go func() {
		defer close(sendErr)
		/*
		 * Send the message 'foo bar baz' to the syslog server
		 */
		client, err := NewClient(ConnectionUDP, host, nil)
		if err != nil {
			sendErr <- fmt.Errorf("could not initialize server: %s", err)
			return
		}
		client.Hostname = "testing" // overwrite hostname for testing
		defer func() { _ = client.Close() }()
		if err := client.Send("foo bar baz", LOG_LOCAL0|LOG_NOTICE); err != nil {
			sendErr <- fmt.Errorf("could not send message: %s", err)
			return
		}
		sendErr <- nil
	}()
	defer func() {
		err := <-sendErr
		if err != nil {
			t.Fatalf("could not establish sending part: %s", err)
		}
	}()

	buf := make([]byte, 1024)
	n, _, err := conn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("could not read udp: %s", err)
	}
	b := buf[:n]
	if !messageRegex.MatchString(string(b)) {
		t.Fatalf("wrong message: %s", string(b))
	} else {
		t.Logf("correct message: '%s'", string(b))
	}
}

func testNewClientTCP(t *testing.T, useTLS bool) {
	t.Logf("testing tcp with tls '%s'", strconv.FormatBool(useTLS))
	var (
		listener net.Listener
		err      error
	)
	if useTLS {
		listener, err = tls.Listen("tcp", host, tlsConfig)
	} else {
		listener, err = net.Listen("tcp", host)
	}
	if err != nil {
		t.Fatalf("could not listen: %s", err)
	}
	defer func() { _ = listener.Close() }()

	sendErr := make(chan error)
	go func() {
		defer close(sendErr)
		/*
		 * Send the message 'foo bar baz' to the syslog server
		 */
		connectionType := ConnectionTCP
		if useTLS {
			connectionType = ConnectionTLS
		}
		client, err := NewClient(connectionType, host, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			sendErr <- fmt.Errorf("could not initialize server: %s", err)
			return
		}
		client.Hostname = "testing" // overwrite hostname for testing
		defer func() { _ = client.Close() }()
		if err := client.Send("foo bar baz", LOG_LOCAL0|LOG_NOTICE); err != nil {
			sendErr <- fmt.Errorf("could not send message: %s", err)
			return
		}
	}()
	defer func() {
		err := <-sendErr
		if err != nil {
			t.Fatalf("could not establish sending part: %s", err)
		}
	}()

	conn, err := listener.Accept()
	if err != nil {
		t.Fatalf("could not accept connection: %s", err)
	}
	defer func() { _ = conn.Close() }()
	b, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("could not read all: %s", err)
	}
	if !messageRegex.MatchString(string(b)) {
		t.Fatalf("wrong message: %s", string(b))
	} else {
		t.Logf("correct message: '%s'", string(b))
	}
}

type sendFuncType string

const (
	sendPlain sendFuncType = "plain"
	sendJSON  sendFuncType = "json"
	sendRaw   sendFuncType = "raw"
)

func testNewClientHTTP(t *testing.T) {
	testCases := []struct {
		name     string
		sendFunc sendFuncType
	}{
		{name: "plain text", sendFunc: sendPlain},
		{name: "raw", sendFunc: sendRaw},
		{name: "json", sendFunc: sendJSON},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Logf("testing http %s", tc.name)
			testNewClientHTTPSpecific(t, tc.sendFunc)
		})
	}
}

func testNewClientHTTPSpecific(t *testing.T, sendFunc sendFuncType) {
	msgContent := "foo bar baz"
	jsonExpected := sendFunc == sendJSON
	if jsonExpected {
		msgContent = fmt.Sprintf(`{"message":"%s"}`, msgContent)
	}
	rawExpected := sendFunc != sendPlain

	serverErr := make(chan error)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { close(serverErr) }()
		if r.Method != http.MethodPost {
			serverErr <- fmt.Errorf("wrong method: %s", r.Method)
			return
		}
		if jsonExpected != (r.Header.Get("Content-Type") == "application/json") {
			serverErr <- fmt.Errorf("wrong content type: %s", r.Header.Get("Content-Type"))
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			serverErr <- fmt.Errorf("could not read body: %s", err)
			return
		}
		if !rawExpected && !messageRegex.Match(body) || rawExpected && strings.TrimRight(string(body), "\n") != msgContent {
			serverErr <- fmt.Errorf("wrong message: %s", string(body))
		} else {
			t.Logf("correct message: '%s'", string(body))
		}
	}))
	defer ts.Close()

	sendErr := make(chan error)
	go func() {
		defer close(sendErr)
		/*
		 * Send the message 'foo bar baz' to the syslog server
		 */
		client, err := NewClient(ConnectionHTTP, ts.URL, tlsConfig)
		if err != nil {
			sendErr <- fmt.Errorf("could not initialize server: %s", err)
			return
		}
		client.Hostname = "testing" // overwrite hostname for testing
		defer func() { _ = client.Close() }()

		var sendFunction func(message string) error
		switch sendFunc {
		case sendJSON:
			sendFunction = client.SendJSON
		case sendRaw:
			sendFunction = client.SendRaw
		default:
			sendFunction = func(message string) error { return client.Send(message, LOG_LOCAL0|LOG_NOTICE) }
		}
		if err := sendFunction(msgContent); err != nil {
			sendErr <- fmt.Errorf("could not send message: %s", err)
			return
		}
	}()
	defer func() {
		err := <-sendErr
		if err != nil {
			t.Fatalf("could not establish sending part: %s", err)
		}
	}()

	select {
	case err := <-serverErr:
		if err != nil {
			t.Fatalf("server failed to read the message: %s", err)
		}
	case <-time.After(time.Second * 5):
		t.Fatalf("server did not receive the message in time")
	}
}

func init() {
	pemCert, _ := pem.Decode([]byte(tlsCRT))
	if pemCert == nil {
		panic("no test tls certificate")
	}
	pemKey, _ := pem.Decode([]byte(tlsKEY))
	if pemKey == nil {
		panic("no test tls key")
	}
	privateKey, err := x509.ParsePKCS1PrivateKey(pemKey.Bytes)
	if err != nil {
		panic("invalid test tls key")
	}
	cert := &tls.Certificate{
		Certificate: [][]byte{pemCert.Bytes},
		PrivateKey:  privateKey,
	}
	tlsConfig = &tls.Config{
		Certificates: []tls.Certificate{*cert},
		MinVersion:   tls.VersionTLS11,
	}
}

// isTimeout reports whether err is a network timeout.
func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// streamTimeoutClient starts a TCP or TLS server that passes its single
// connection to serve, and returns a client connected to it with the given timeout.
func streamTimeoutClient(t *testing.T, network string, timeout time.Duration, serve func(conn net.Conn)) *Client {
	t.Helper()
	var listener net.Listener
	var err error
	if network == "tls" {
		listener, err = tls.Listen("tcp", host, tlsConfig)
	} else {
		listener, err = net.Listen("tcp", host)
	}
	if err != nil {
		t.Fatalf("could not listen: %s", err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = listener.Close()
		<-done // ensure the goroutine is finished before returning
	})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			t.Errorf("could not accept connection: %s", err)
			return
		}
		defer func() { _ = conn.Close() }()
		if tlsConn, ok := conn.(*tls.Conn); ok {
			// Handshake is lazy and will be done on first read/write, but we want to ensure it is done before we block the connection
			if err := tlsConn.Handshake(); err != nil {
				t.Errorf("handshake failed: %s", err)
				return
			}
		}
		if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Errorf("could not set read deadline: %s", err)
			return
		}
		serve(conn)
	}()
	client, err := NewClientWithOptions(ConnectionType(network), listener.Addr().String(),
		WithTLSConfig(&tls.Config{InsecureSkipVerify: true}), WithTimeout(timeout))
	if err != nil {
		t.Fatalf("could not create client: %s", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// TestStreamWithTimeout checks that a message to a stalled server times out
// and that the connection is closed after the resulting partial write.
func TestStreamWithTimeout(t *testing.T) {
	for _, network := range []string{"tcp", "tls"} {
		t.Run(network, func(t *testing.T) {
			release := make(chan struct{})
			readErr := make(chan error, 1)
			// The timeout must leave room to start the write, or nothing is written
			// and the connection legitimately stays open.
			const timeout = 500 * time.Millisecond
			client := streamTimeoutClient(t, network, timeout, func(conn net.Conn) {
				<-release // Do not read until the client has timed out
				// The read ends before its deadline only if the client closed the connection
				_, err := io.Copy(io.Discard, conn)
				readErr <- err
			})

			var data = make([]byte, 10*1024*1024) // 10MB of data (hex encoded, so effectively 20) to ensure it is not just cached in the kernel
			_, _ = rand.Read(data)
			start := time.Now()
			err := client.SendRaw(hex.EncodeToString(data))
			elapsed := time.Since(start)
			close(release)
			if !isTimeout(err) {
				t.Fatalf("expected timeout error, got: %v", err)
			}
			if elapsed > timeout+time.Second {
				t.Fatalf("message blocked for %s, far longer than the timeout", elapsed)
			}
			if err := <-readErr; isTimeout(err) {
				t.Fatalf("connection was not closed after partial write: %v", err)
			}
		})
	}
}

// TestStreamWithTimeoutMultipleWrites checks that the timeout applies to each
// message on its own: a message sent after the previous one's deadline has
// passed still succeeds.
func TestStreamWithTimeoutMultipleWrites(t *testing.T) {
	for _, network := range []string{"tcp", "tls"} {
		t.Run(network, func(t *testing.T) {
			received := make(chan string, 1)
			const timeout = 50 * time.Millisecond
			client := streamTimeoutClient(t, network, timeout, func(conn net.Conn) {
				b, err := io.ReadAll(conn)
				if err != nil {
					t.Errorf("could not read all: %s", err)
				}
				received <- string(b)
			})

			for i, message := range []string{"foo", "bar", "baz"} {
				if i > 0 {
					time.Sleep(2 * timeout) // let the previous write's deadline pass
				}
				if err := client.SendRaw(message); err != nil {
					t.Fatalf("could not send message %d: %s", i, err)
				}
			}
			if err := client.Close(); err != nil {
				t.Fatalf("could not close client: %s", err)
			}
			if got := <-received; got != "foo\nbar\nbaz\n" {
				t.Fatalf("wrong messages: %q", got)
			}
		})
	}
}

func TestHTTPWithTimeout(t *testing.T) {
	release := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer ts.Close()
	defer close(release)

	client, err := NewClientWithOptions(ConnectionHTTP, ts.URL, WithTimeout(50*time.Millisecond))
	if err != nil {
		t.Fatalf("could not create client: %s", err)
	}
	defer func() { _ = client.Close() }()
	if err := client.SendRaw("foo"); !isTimeout(err) {
		t.Fatalf("expected timeout error, got: %v", err)
	}
}

// TestWithTimeoutResolve checks that the timeout also limits resolving the
// host name of an HTTP server while the client is created.
func TestWithTimeoutResolve(t *testing.T) {
	oldResolver := net.DefaultResolver
	defer func() { net.DefaultResolver = oldResolver }()
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done() // DNS server never answers
			return nil, ctx.Err()
		},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		client, err := NewClientWithOptions(ConnectionHTTP, "http://slow.invalid/", WithTimeout(50*time.Millisecond))
		if err != nil {
			t.Errorf("could not create client: %s", err)
			return
		}
		_ = client.Close()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("creating the client blocked on name resolution despite the timeout")
	}
}
