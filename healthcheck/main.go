// Command healthcheck probes the local OPA health API for Docker health checks.
package main

import (
	"fmt"
	"net/http"
	"os"
	"time"
)

const healthURL = "http://127.0.0.1:8181/health"

func check(client *http.Client, url string) error {
	response, err := client.Get(url)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected HTTP status: %s", response.Status)
	}
	return nil
}

func main() {
	client := &http.Client{Timeout: 2 * time.Second}
	if err := check(client, healthURL); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
