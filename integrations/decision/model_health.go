package decision

import (
	"context"
	"encoding/json"
	"time"
)

// Probe checks the fixed local inventory or hosted model metadata only.
// It never submits a prompt or pulls a model.
func (worker *AdvisoryWorker) Probe(ctx context.Context) (json.RawMessage, error) {
	unknown := json.RawMessage(`{"recorded":false,"status":"UNKNOWN"}`)
	if !worker.checked.runtime.HealthConfigured() {
		return unknown, nil
	}
	c := worker.checked.configuration
	desired, err := worker.checked.runtime.ReadAdvisory(ctx, c.ProviderID, c.Provider.Model, c.Provider.Version)
	if err != nil || !desired.Enabled {
		return unknown, nil
	}
	defer clear(desired.Witness)
	if worker.checked.matchInstalledProfile(desired) != nil {
		return unknown, nil
	}
	started := time.Now()
	budget := 10 * time.Second
	if worker.localModel != "" {
		budget = 3 * time.Second
	}
	probe, cancel := context.WithTimeout(ctx, budget)
	status, reason := "AVAILABLE", "NONE"
	if worker.localModel != "" {
		err = worker.checkLocalModel(probe)
		if err != nil {
			status, reason = "UNAVAILABLE", "TARGET_UNAVAILABLE"
			if probe.Err() != nil {
				reason = "TIMEOUT"
			}
		}
	} else {
		credential, readErr := PrivateFile(c.CredentialPath, 8192)
		status, reason = "UNAVAILABLE", "CREDENTIAL_UNAVAILABLE"
		if readErr == nil {
			status, reason = probeHostedMetadata(probe, c.Provider, worker.http, credential)
		}
		clear(credential)
	}
	duration := time.Since(started).Milliseconds()
	cancel()
	if worker.checked.runtime.RecordHealth(ctx, desired.Desired, status, reason, duration) != nil {
		return unknown, nil
	}
	return json.RawMessage(`{"recorded":true,"status":"` + status + `"}`), nil
}
