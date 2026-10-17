// A local read-only advisory tool. Built-in synthetic inputs only; no managed
// execution, tenant text ingestion, credential output or lifecycle promotion.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	decision "veraxiv.local/integrations/decision"
)

func run() error {
	example := flag.String("example", "", "built-in synthetic example ID, all, or list")
	provider := flag.String("provider", "jev", "jev, clef, clef-flash, or openai")
	credential := flag.String("credential-file", "", "absolute owner-only credential-file path")
	account := flag.String("cloudflare-account", "", "Cloudflare account ID (Clef only)")
	flag.Parse()
	if flag.NArg() != 0 {
		return decision.ErrUnavailable
	}
	ids := decision.EvidenceExampleIDs()
	if *example == "list" {
		fmt.Println(strings.Join(ids, "\n"))
		return nil
	}
	if *example != "all" {
		found := false
		for _, id := range ids {
			if id == *example {
				found = true
			}
		}
		if !found {
			return decision.ErrUnavailable
		}
		ids = []string{*example}
	}
	config := decision.Configuration{Implementation: "TYPESAFE_JEV", Model: "jev-1.13.0", Version: "jev-1.13.0"}
	switch *provider {
	case "jev":
		if *account != "" {
			return decision.ErrUnavailable
		}
	case "openai":
		if *account != "" {
			return decision.ErrUnavailable
		}
		config.Implementation = "OPENAI_DECISIONS"
		config.Model = "gpt-6-luna"
		config.Version = "hosted-unqualified"
	case "clef", "clef-flash":
		config.Implementation = "CLOUDFLARE_CLEF"
		if *provider == "clef-flash" {
			config.Implementation = "CLOUDFLARE_CLEF_FLASH"
		}
		config.Model = "@cf/cloudflare/" + *provider
		config.Version = "hosted-unqualified"
		config.CloudflareAccountID = *account
	default:
		return decision.ErrUnavailable
	}
	client, err := decision.New(config)
	if err != nil {
		return err
	}
	token, err := decision.PrivateFile(*credential, 8192)
	if err != nil {
		return err
	}
	defer clear(token)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	fmt.Printf("# Synthetic advisory evidence review\n\nContract: %s\nProvider: %s\nAuthorization: NONE\nThresholds: development only; no qualification claim\n\n", decision.EvidenceReviewContract, config.Model)
	for _, id := range ids {
		result, err := decision.ReviewSyntheticEvidence(ctx, client, config, token, id)
		fmt.Printf("## %s\n\nResult: %s\nSource: %s\nElapsed: %d ms\n", id, result.Status, result.SourceDigest, result.ElapsedMS)
		if err != nil {
			fmt.Println("Provider unavailable; no successful review claimed.")
			return decision.ErrUnavailable
		}
		fmt.Printf("Support: %.3f; contradiction: %.3f; sufficient evidence: %.3f\n\n", result.Probabilities["supported"], result.Probabilities["contradicted"], result.Probabilities["sufficient"])
	}
	return nil
}

func main() {
	if run() != nil {
		fmt.Fprintln(os.Stderr, "ADVISORY_REVIEW_UNAVAILABLE: check the example, provider and private credential configuration")
		os.Exit(1)
	}
}
