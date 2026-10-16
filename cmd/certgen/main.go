package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/reference-implementations/kyverno-go-admission-lab/internal/certs"
)

func main() {
	serviceName := flag.String("service", "kyverno-lab-webhook", "Kubernetes Service name for the webhook")
	namespace := flag.String("namespace", "kyverno-lab", "Kubernetes Namespace for the webhook")
	outputDir := flag.String("output-dir", "certs", "Directory where certificates will be written")
	printCABundle := flag.Bool("print-ca-bundle", false, "Print base64-encoded CA bundle to stdout")
	flag.Parse()

	bundle, err := certs.GenerateWebhookCertificates(*serviceName, *namespace, nil)
	if err != nil {
		log.Fatalf("failed to generate webhook certificates: %v", err)
	}

	if err := bundle.SaveToDir(*outputDir); err != nil {
		log.Fatalf("failed to save certificates to %s: %v", *outputDir, err)
	}

	if *printCABundle {
		fmt.Print(bundle.CABundleBase64())
	} else {
		log.Printf("Successfully generated TLS certificates in %s for %s.%s.svc", *outputDir, *serviceName, *namespace)
	}
	os.Exit(0)
}
