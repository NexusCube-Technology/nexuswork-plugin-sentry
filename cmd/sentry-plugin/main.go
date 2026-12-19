package main

import (
	"log"

	sdk "github.com/NexusCube-Technology/nexuswork-plugin-sdk-go"

	"github.com/NexusCube-Technology/nexuswork-plugin-sentry/internal/sentry"
)

func main() {
	srv := sdk.NewServer(sentry.Manifest())
	sentry.RegisterHandlers(srv)

	log.Printf("nexuswork-plugin-sentry %s listening...", sentry.PluginVersion)
	if err := srv.ListenAndServe(""); err != nil {
		log.Fatalf("sentry plugin server exited: %v", err)
	}
}
