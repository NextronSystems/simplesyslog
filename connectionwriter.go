package simplesyslog

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// connWriter is used to write to the connection.
type ConnectionWriter interface {
	// WriteString writes a string to the connection. If contentType is set, it will be
	// used as the Content-Type header for HTTP(S) connections.
	WriteString(s string, contentType string) (int, error)
	// SourceIP returns the source IP of the connection.
	SourceIP() (net.IP, error)
	// Exceeds checks if the number of bytes written exceeds the specified byte limit.
	Exceeds(byteLimit int64) bool
	// Close closes the connection gracefully.
	Close() error
}

// Option configures the connection made by NewClientWithOptions or
// NewConnectionWriterWithOptions.
type Option func(*options)

type options struct {
	tlsConfig *tls.Config
	timeout   time.Duration
}

// WithTLSConfig sets the TLS configuration for TLS and HTTPS connections.
func WithTLSConfig(config *tls.Config) Option {
	return func(o *options) { o.tlsConfig = config }
}

// WithTimeout limits how long establishing the connection and sending each
// message may block, including resolving the server's host name. A message
// that hits the timeout fails with an error. On TCP and TLS, a write only
// blocks once the send buffer is full, so a stalled server is noticed late; if
// part of a message was written by then, the connection is closed. A timeout
// of 0 means no limit.
func WithTimeout(timeout time.Duration) Option {
	return func(o *options) { o.timeout = timeout }
}

// NewConnectionWriter connects to the server at address. tlsconfig is used for
// TLS and HTTPS connections and may be nil. Use NewConnectionWriterWithOptions
// to set further options, such as a timeout.
func NewConnectionWriter(connectionType ConnectionType, address string, tlsconfig *tls.Config) (ConnectionWriter, error) {
	return NewConnectionWriterWithOptions(connectionType, address, WithTLSConfig(tlsconfig))
}

// NewConnectionWriterWithOptions connects to the server at address, configured by opts.
func NewConnectionWriterWithOptions(connectionType ConnectionType, address string, opts ...Option) (ConnectionWriter, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	// Validate data
	switch connectionType {
	case ConnectionUDP, ConnectionTCP, ConnectionTLS, ConnectionHTTP:
	default:
		return nil, fmt.Errorf("unknown connection type '%s'", connectionType)
	}
	if connectionType == ConnectionHTTP {
		defaultTransport, isTransport := http.DefaultTransport.(*http.Transport)
		if !isTransport {
			panic("DefaultTransport is not of type *http.Transport")
		}
		transport := defaultTransport
		if o.tlsConfig != nil {
			transport = defaultTransport.Clone()
			transport.TLSClientConfig = o.tlsConfig
		}
		return &httpWriter{
			httpURL: address,
			client:  http.Client{Transport: transport, Timeout: o.timeout},
		}, nil
	}

	var conn net.Conn
	var err error
	// connect via udp / tcp / tls
	dialer := &net.Dialer{Timeout: o.timeout}
	if connectionType == ConnectionTLS {
		conn, err = tls.DialWithDialer(dialer, string(ConnectionTCP), address, o.tlsConfig)
	} else {
		conn, err = dialer.Dial(string(connectionType), address)
	}
	if err != nil {
		return nil, err
	}
	return &basicWriter{conn: conn, timeout: o.timeout}, nil
}

type httpWriter struct {
	httpURL      string
	client       http.Client
	bytesWritten int64 // Number of bytes written
}

// WriteString writes a string to the connection.
func (h *httpWriter) WriteString(s string, contentType string) (int, error) {
	// No trailing newline in HTTP message body
	s = strings.TrimRight(s, "\n")
	// Send the message via HTTP(S)
	if contentType == "" {
		contentType = "text/plain"
	}
	resp, err := h.client.Post(h.httpURL, contentType, strings.NewReader(s))
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("HTTP request to write the message failed with status code %d", resp.StatusCode)
	}
	h.bytesWritten += int64(len(s))
	return len(s), nil
}

func (h *httpWriter) Exceeds(byteLimit int64) bool {
	return h.bytesWritten > byteLimit
}

func (h *httpWriter) Close() error {
	h.client.CloseIdleConnections()
	return nil
}

func (h *httpWriter) SourceIP() (net.IP, error) {
	var addr string
	url, err := url.Parse(h.httpURL)
	if err != nil || url.Host == "" {
		return net.IP{}, fmt.Errorf("could not determine host from URL '%s'", h.httpURL)
	}
	addr = url.Host
	if url.Port() == "" {
		addr += ":80"
	}
	// Create a temporary, non-physical connection to determine the local IP (no handshake in UDP).
	// Resolving the host can still block, so the timeout applies here as well.
	conn, err := (&net.Dialer{Timeout: h.client.Timeout}).Dial("udp", addr)
	if err != nil {
		return net.IP{}, fmt.Errorf("could not create logical connection to determine local IP: %w", err)
	}
	defer func() { _ = conn.Close() }()
	localAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return net.IP{}, fmt.Errorf("could not determine local IP from connection: %s", conn.LocalAddr().String())
	}
	return localAddr.IP, nil
}

// basicWriter writes messages to a TCP/UDP connection.
type basicWriter struct {
	conn         net.Conn
	timeout      time.Duration // Limit for each write, 0 for none
	bytesWritten int64         // Number of bytes written
}

// WriteString writes a string to the connection.
func (b *basicWriter) WriteString(s string, contentType string) (int, error) {
	// While a terminating line break is not required in the RFC, it is "informal standard",
	// especially for data streams like TCP where we don't have the "one message per datagram" concept.
	if !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	if b.timeout > 0 {
		if err := b.conn.SetWriteDeadline(time.Now().Add(b.timeout)); err != nil {
			return 0, err
		}
	}
	// Send the message via TCP/UDP
	n, err := fmt.Fprint(b.conn, s)
	b.bytesWritten += int64(n)
	if n > 0 && err != nil {
		// Partial write, connection is unusable from now on, so close it
		conn := b.conn
		if tlsConn, ok := conn.(*tls.Conn); ok {
			// Close the underlying connection directly: tls.Conn.Close first sends a
			// close_notify alert, which blocks for up to 5 seconds if the server has stalled.
			// See https://pkg.go.dev/crypto/tls#Conn.Close
			conn = tlsConn.NetConn()
		}
		_ = conn.Close()
	}
	return n, err
}

func (b *basicWriter) SourceIP() (net.IP, error) {
	switch addr := b.conn.LocalAddr().(type) {
	case *net.TCPAddr:
		return addr.IP, nil
	case *net.UDPAddr:
		return addr.IP, nil
	default:
		return net.IP{}, fmt.Errorf("could not determine local IP from connection: %s", b.conn.LocalAddr().String())
	}
}

func (b *basicWriter) Exceeds(byteLimit int64) bool {
	return b.bytesWritten > byteLimit
}

func (b *basicWriter) Close() error {
	return b.conn.Close()
}
