package main

import (
	"context"
	"crypto/tls"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/reference-implementations/kyverno-go-admission-lab/internal/admission"
)

func main() {
	var (
		port        = flag.Int("port", 8443, "Webhook server port")
		bindAddress = flag.String("bind-address", "0.0.0.0", "Webhook server bind address")
		tlsCertFile = flag.String("tls-cert-file", "/etc/webhook/certs/tls.crt", "Path to TLS cert file")
		tlsKeyFile  = flag.String("tls-key-file", "/etc/webhook/certs/tls.key", "Path to TLS private key file")
	)
	flag.Parse()

	addr := net.JoinHostPort(*bindAddress, strconv.Itoa(*port))
	logger := log.New(os.Stdout, "[kyverno-lab-webhook] ", log.LstdFlags|log.Lmsgprefix)
	logger.Printf("starting mutating admission webhook on %s", addr)

	// Verify TLS files exist
	if _, err := os.Stat(*tlsCertFile); err != nil {
		logger.Fatalf("TLS cert file not accessible at %s: %v", *tlsCertFile, err)
	}
	if _, err := os.Stat(*tlsKeyFile); err != nil {
		logger.Fatalf("TLS key file not accessible at %s: %v", *tlsKeyFile, err)
	}

	handler := admission.NewHandler(logger)
	router := admission.NewRouter(handler)

	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
		},
	}

	server := &http.Server{
		Addr:              addr,
		Handler:           router,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
	}

	idleConnsClosed := make(chan struct{})
	go func() {
		sigint := make(chan os.Signal, 1)
		signal.Notify(sigint, os.Interrupt, syscall.SIGTERM)
		<-sigint

		logger.Println("shutdown signal received, exiting gracefully...")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		if err := server.Shutdown(ctx); err != nil {
			logger.Printf("HTTP server Shutdown error: %v", err)
		}
		close(idleConnsClosed)
	}()

	if err := server.ListenAndServeTLS(*tlsCertFile, *tlsKeyFile); err != nil && err != http.ErrServerClosed {
		logger.Fatalf("HTTP server ListenAndServeTLS error: %v", err)
	}

	<-idleConnsClosed
	logger.Println("server stopped cleanly")
}
