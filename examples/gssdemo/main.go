package main

import (
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/pdvcs/gogss"
)

func main() {
	url := "http://web.maclab.local"
	if len(os.Args) > 1 {
		url = os.Args[1]
	}

	client := &http.Client{
		Transport: &gogss.Transport{},
	}

	fmt.Printf("Fetching authenticated URL: %s\n", url)
	resp, err := client.Get(url)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading response: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Response Status: %s\n", resp.Status)
	fmt.Printf("Response Body:\n%s\n", string(body))
}
