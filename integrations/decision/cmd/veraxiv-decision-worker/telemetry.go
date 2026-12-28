package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"

	runtimeconfig "veraxiv.local/integrations/runtimeconfig"
)

type operationalWorker struct {
	worker                   evaluator
	applied, evaluate, probe *runtimeconfig.Operation
}

func workerTelemetry(cfg configuration) (*runtimeconfig.Telemetry, error) {
	return runtimeconfig.NewTelemetry(cfg.Telemetry, os.Getenv("VERAXIV_RUNTIME_MODE") == "LOCAL_SANDBOX")
}
func instrumentWorker(telemetry *runtimeconfig.Telemetry, mode string, worker evaluator) (evaluator, error) {
	operation := "decision.evaluate"
	switch mode {
	case "advisory":
		operation = "advisory.summarize"
	case "evidence-review":
		operation = "evidence.review"
	case "", "decision":
	default:
		return nil, errors.New("worker telemetry mode rejected")
	}
	evaluate, err := telemetry.Operation("veraxiv-model-worker", operation)
	if err != nil {
		return nil, err
	}
	applied, err := telemetry.Operation("veraxiv-model-worker", "runtime.configuration.apply")
	if err != nil {
		return nil, err
	}
	probe, err := telemetry.Operation("veraxiv-model-worker", "model.health.probe")
	if err != nil {
		return nil, err
	}
	return &operationalWorker{worker: worker, applied: applied, evaluate: evaluate, probe: probe}, nil
}
func (worker *operationalWorker) Applied(ctx context.Context) error {
	return worker.applied.Run(func() error { return worker.worker.Applied(ctx) })
}
func (worker *operationalWorker) Evaluate(ctx context.Context, input json.RawMessage) (result json.RawMessage, err error) {
	err = worker.evaluate.Run(func() error {
		var callErr error
		result, callErr = worker.worker.Evaluate(ctx, input)
		return callErr
	})
	return
}
func (worker *operationalWorker) Probe(ctx context.Context) (result json.RawMessage, err error) {
	err = worker.probe.Run(func() error {
		var callErr error
		result, callErr = worker.worker.Probe(ctx)
		return callErr
	})
	return
}
