package edgeai

import (
	"testing"
)

func TestDetectorConfig(t *testing.T) {
	c := Config{
		Enabled:           true,
		ModelPath:         "/models/anomaly.onnx",
		ModelType:         ModelTypeIsolationForest,
		ModelVersion:      "1.0.0",
		AnomalyThreshold:  0.7,
		UpdateInterval:    3600,
		InferenceInterval: 60,
	}
	d := NewDetector(c)

	cfg := d.Config()
	if !cfg.Enabled || cfg.ModelType != ModelTypeIsolationForest || cfg.ModelVersion != "1.0.0" {
		t.Fatal("config not applied correctly")
	}
	if cfg.AnomalyThreshold != 0.7 {
		t.Fatal("expected anomaly threshold 0.7")
	}
}

func TestDetectorModelTypeVersion(t *testing.T) {
	d := NewDetector(Config{
		Enabled:       true,
		ModelPath:     "/models/test.onnx",
		ModelType:     ModelTypeAutoencoder,
		ModelVersion:  "2.0.0",
		AnomalyThreshold: 0.8,
	})

	if d.ModelType() != ModelTypeAutoencoder {
		t.Fatalf("expected model type Autoencoder, got %s", d.ModelType())
	}
	if d.ModelVersion() != "2.0.0" {
		t.Fatalf("expected model version 2.0.0, got %s", d.ModelVersion())
	}
}

func TestDetectorDetect(t *testing.T) {
	d := NewDetector(Config{
		Enabled:           true,
		ModelPath:         "/models/test.onnx",
		ModelType:         ModelTypeIsolationForest,
		ModelVersion:      "1.0.0",
		AnomalyThreshold:  0.7,
	})

	// Model not loaded yet
	if d.IsLoaded() {
		t.Fatal("expected model not loaded")
	}

	result, err := d.Detect([]float64{10, 5, 1})
	if err == nil {
		t.Fatal("expected error when model not loaded")
	}
	if result != nil {
		t.Fatal("expected nil result when model not loaded")
	}
}

func TestDetectorLoadModel(t *testing.T) {
	d := NewDetector(Config{
		Enabled:       true,
		ModelPath:     "/models/test.onnx",
		ModelType:     ModelTypeIsolationForest,
		ModelVersion:  "1.0.0",
		AnomalyThreshold: 0.7,
	})

	if err := d.LoadModel(); err != nil {
		t.Fatalf("load model: %v", err)
	}

	if !d.IsLoaded() {
		t.Fatal("expected model loaded")
	}

	result, err := d.Detect([]float64{10, 5, 1})
	if err != nil {
		t.Fatalf("detect: %v", err)
	}
	if result.AnomalyScore < 0 || result.AnomalyScore > 1 {
		t.Fatalf("expected score in [0,1], got %v", result.AnomalyScore)
	}
	if result.ModelType != ModelTypeIsolationForest {
		t.Fatalf("expected model type IsolationForest, got %s", result.ModelType)
	}
	if result.ModelVersion != "1.0.0" {
		t.Fatalf("expected model version 1.0.0, got %s", result.ModelVersion)
	}
}

func TestDetectorIsAnomaly(t *testing.T) {
	d := NewDetector(Config{
		Enabled:       true,
		ModelPath:     "/models/test.onnx",
		ModelType:     ModelTypeIsolationForest,
		ModelVersion:  "1.0.0",
		AnomalyThreshold: 0.7,
	})

	if d.IsAnomaly(0.5) {
		t.Fatal("expected not anomaly for score 0.5")
	}
	if !d.IsAnomaly(0.8) {
		t.Fatal("expected anomaly for score 0.8")
	}
	if !d.IsAnomaly(0.7) {
		t.Fatal("expected anomaly for score exactly at threshold 0.7")
	}
}

func TestDetectorUpdateConfig(t *testing.T) {
	d := NewDetector(Config{
		Enabled:       true,
		ModelPath:     "/models/v1.onnx",
		ModelType:     ModelTypeIsolationForest,
		ModelVersion:  "1.0.0",
		AnomalyThreshold: 0.7,
	})

	d.UpdateConfig(Config{
		Enabled:       true,
		ModelPath:     "/models/v2.onnx",
		ModelType:     ModelTypeAutoencoder,
		ModelVersion:  "2.0.0",
		AnomalyThreshold: 0.8,
	})

	cfg := d.Config()
	if cfg.ModelType != ModelTypeAutoencoder || cfg.ModelVersion != "2.0.0" || cfg.AnomalyThreshold != 0.8 {
		t.Fatal("config not updated correctly")
	}
	if d.ModelType() != ModelTypeAutoencoder || d.ModelVersion() != "2.0.0" {
		t.Fatal("model not updated correctly")
	}
}
