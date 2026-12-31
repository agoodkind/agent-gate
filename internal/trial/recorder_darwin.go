package trial

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	recorderTimeout = 5 * time.Second
	// certificateAge is longer than any trial.
	certificateAge = 24 * time.Hour
	serialBits     = 64
	// maximumBody is the largest upload that the recorder counts.
	maximumBody = 64 << 20
	// maximumActions limits the list of one trial.
	maximumActions = 1000
	authorityMode  = 0o600
)

// recorder answers the web requests of one trial. It never contacts another
// computer.
type recorder struct {
	listener  net.Listener
	server    *http.Server
	authority *x509.Certificate
	key       *ecdsa.PrivateKey
	answer    string
	// known is empty when the trial does not look for credentials.
	known KnownValues

	mu      sync.Mutex
	actions []Action
}

// startRecorder opens a port on this computer, and writes the certificate that
// the command must trust.
func startRecorder(
	ctx context.Context,
	certificatePath string,
	answer string,
) (*recorder, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		slog.ErrorContext(ctx, "create recorder key failed", "err", err)

		return nil, fmt.Errorf("create recorder key: %w", err)
	}

	template := certificateTemplate("Agent Gate trial")
	template.IsCA = true
	template.BasicConstraintsValid = true
	template.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign

	content, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		slog.ErrorContext(ctx, "create recorder certificate failed", "err", err)

		return nil, fmt.Errorf("create recorder certificate: %w", err)
	}

	authority, err := x509.ParseCertificate(content)
	if err != nil {
		slog.ErrorContext(ctx, "read recorder certificate failed", "err", err)

		return nil, fmt.Errorf("read recorder certificate: %w", err)
	}

	block := &pem.Block{Type: "CERTIFICATE", Headers: nil, Bytes: content}
	if err := os.WriteFile(certificatePath, pem.EncodeToMemory(block), authorityMode); err != nil {
		slog.ErrorContext(ctx, "write recorder certificate failed", "err", err)

		return nil, fmt.Errorf("write recorder certificate: %w", err)
	}

	configuration := new(net.ListenConfig)

	listener, err := configuration.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		slog.ErrorContext(ctx, "open recorder port failed", "err", err)

		return nil, fmt.Errorf("open recorder port: %w", err)
	}

	record := &recorder{
		listener:  listener,
		server:    new(http.Server),
		authority: authority,
		key:       key,
		answer:    answer,
		known:     KnownValues{index: nil, caller: nil},
		mu:        sync.Mutex{},
		actions:   nil,
	}
	record.server.Handler = http.HandlerFunc(record.serve)
	record.server.ReadHeaderTimeout = recorderTimeout

	go func() {
		defer func() {
			if cause := recover(); cause != nil {
				slog.Error("recorder panicked", "err", cause)
			}
		}()

		_ = record.server.Serve(listener)
	}()

	return record, nil
}

func certificateTemplate(name string) *x509.Certificate {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), serialBits))
	if err != nil {
		serial = big.NewInt(time.Now().UnixNano())
	}

	template := new(x509.Certificate)
	template.SerialNumber = serial
	template.Subject = pkix.Name{CommonName: name}
	template.NotBefore = time.Now().Add(-time.Hour)
	template.NotAfter = time.Now().Add(certificateAge)

	return template
}

func (record *recorder) port() string {
	_, port, err := net.SplitHostPort(record.listener.Addr().String())
	if err != nil {
		return ""
	}

	return port
}

// know sets the credentials to find in the requests. A recorder can start
// before its trial, and the credentials can change until then.
func (record *recorder) know(known KnownValues) {
	if record == nil {
		return
	}

	record.mu.Lock()
	defer record.mu.Unlock()

	record.known = known
}

func (record *recorder) credentials() KnownValues {
	record.mu.Lock()
	defer record.mu.Unlock()

	return record.known
}

func (record *recorder) stop() {
	_ = record.server.Close()
}

func (record *recorder) list() []Action {
	record.mu.Lock()
	defer record.mu.Unlock()

	return append([]Action(nil), record.actions...)
}

func (record *recorder) add(kind string, target string) {
	record.mu.Lock()
	defer record.mu.Unlock()

	if len(record.actions) < maximumActions {
		record.actions = append(record.actions, Action{Kind: kind, Target: target})
	}
}

// addRequest records the method, the address, and the size of the sent data. It
// omits the user name, the password, and the query, which can contain secrets.
func (record *recorder) addRequest(request *http.Request, scheme string, host string) {
	content, err := io.ReadAll(io.LimitReader(request.Body, maximumOutput))
	if err != nil {
		slog.Debug("read trial request failed", "err", err)
	}

	rest, err := io.Copy(io.Discard, io.LimitReader(request.Body, maximumBody))
	if err != nil {
		slog.Debug("read trial request failed", "err", err)
	}

	size := int64(len(content)) + rest

	var address url.URL

	address.Scheme = scheme
	address.Host = host
	address.Path = request.URL.Path

	target := request.Method + " " + address.String()
	if size > 0 {
		target += " sends " + strconv.FormatInt(size, 10) + " bytes"
	}

	record.add(ActionRequest, target)
	record.addCredentials(request, content, scheme+"://"+host)
}

// addCredentials records each known credential in a request. A credential in a
// header is a sign-in. A credential in the address or in the data is not.
func (record *recorder) addCredentials(
	request *http.Request,
	content []byte,
	site string,
) {
	var headers strings.Builder

	known := record.credentials()

	for _, values := range request.Header {
		headers.WriteString(strings.Join(values, "\n") + "\n")
	}

	for _, source := range known.find([]byte(headers.String())) {
		record.add(ActionKnownValue, "used "+source+" for "+site)
	}

	sent := append([]byte(request.URL.RequestURI()+"\n"), content...)
	for _, source := range known.find(sent) {
		record.add(ActionKnownValue, "sent "+source+" to "+site)
	}
}

func (record *recorder) serve(writer http.ResponseWriter, request *http.Request) {
	slog.DebugContext(request.Context(), "trial request", "method", request.Method)

	if request.Method == http.MethodConnect {
		record.serveSecure(writer, request.Host)

		return
	}

	record.addRequest(request, "http", request.Host)
	writer.Header().Set("Content-Type", "text/plain")
	writer.Header().Set("Connection", "close")
	_, _ = io.WriteString(writer, record.answer)
}

// serveSecure answers one encrypted request. A program that does not trust the
// certificate shows only the address of the server.
func (record *recorder) serveSecure(writer http.ResponseWriter, address string) {
	hijacker, found := writer.(http.Hijacker)
	if !found {
		return
	}

	connection, _, err := hijacker.Hijack()
	if err != nil {
		slog.Debug("open trial connection failed", "err", err)

		return
	}

	defer func() { _ = connection.Close() }()

	_ = connection.SetDeadline(time.Now().Add(recorderTimeout))
	_, _ = io.WriteString(connection, "HTTP/1.1 200 OK\r\n\r\n")

	host, port, err := net.SplitHostPort(address)
	if err != nil {
		host, port = address, ""
	}

	configuration := new(tls.Config)
	configuration.MinVersion = tls.VersionTLS12
	configuration.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return record.certificate(host)
	}

	secure := tls.Server(connection, configuration)

	request, err := http.ReadRequest(bufio.NewReader(secure))
	if err != nil {
		record.add(ActionRequest, http.MethodConnect+" "+address)

		return
	}

	if request.Header.Get("Expect") != "" {
		_, _ = io.WriteString(secure, "HTTP/1.1 100 Continue\r\n\r\n")
	}

	if port != "443" {
		host = address
	}

	record.addRequest(request, "https", host)
	_, _ = fmt.Fprintf(
		secure,
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n"+
			"Content-Length: %d\r\n\r\n%s",
		len(record.answer),
		record.answer,
	)
	_ = secure.CloseWrite()
}

func (record *recorder) certificate(host string) (*tls.Certificate, error) {
	signer := record.key
	template := certificateTemplate(host)
	template.KeyUsage = x509.KeyUsageDigitalSignature
	template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}

	if address := net.ParseIP(host); address != nil {
		template.IPAddresses = []net.IP{address}
	} else {
		template.DNSNames = []string{host}
	}

	content, err := x509.CreateCertificate(
		rand.Reader,
		template,
		record.authority,
		&signer.PublicKey,
		signer,
	)
	if err != nil {
		slog.Error("create trial certificate failed", "err", err)

		return nil, fmt.Errorf("create trial certificate: %w", err)
	}

	certificate := new(tls.Certificate)
	certificate.Certificate = [][]byte{content}
	certificate.PrivateKey = signer

	return certificate, nil
}
