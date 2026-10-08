package institutionnode

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"
)

// Listeners are a running node's two servers: the mTLS data plane uKYC calls,
// and the institution's own app API.
type Listeners struct {
	Data, App         *http.Server
	DataAddr, AppAddr string
}

// Close stops both.
func (l *Listeners) Close() {
	_ = l.Data.Close()
	_ = l.App.Close()
}

// Serve starts the node's two listeners and returns once both are accepting.
// The data plane requires a client certificate from the configured CA, and its
// handler admits only uKYC's core.
func (n *Node) Serve() (*Listeners, error) {
	cert, err := tls.LoadX509KeyPair(n.cfg.TLSCert, n.cfg.TLSKey)
	if err != nil {
		return nil, fmt.Errorf("institutionnode: the node's certificate: %w", err)
	}
	caPEM, err := os.ReadFile(n.cfg.ClientCA)
	if err != nil {
		return nil, fmt.Errorf("institutionnode: the client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("institutionnode: the client CA is not PEM")
	}
	app, err := n.AppHandler()
	if err != nil {
		return nil, err
	}
	dl, err := tls.Listen("tcp", n.cfg.ListenData, &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: pool,
		ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13})
	if err != nil {
		return nil, err
	}
	al, err := net.Listen("tcp", n.cfg.ListenApp)
	if err != nil {
		_ = dl.Close()
		return nil, err
	}
	l := &Listeners{
		Data:     &http.Server{Handler: n.DataHandler(), ReadHeaderTimeout: 5 * time.Second},
		App:      &http.Server{Handler: app, ReadHeaderTimeout: 5 * time.Second},
		DataAddr: dl.Addr().String(), AppAddr: al.Addr().String(),
	}
	go func() { _ = l.Data.Serve(dl) }()
	go func() { _ = l.App.Serve(al) }()
	return l, nil
}
