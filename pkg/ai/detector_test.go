package ai

import (
	"testing"
)

func TestDetectorTrainAndScore(t *testing.T) {
	d := NewDetector(Config{Enabled: true, AnomalyThreshold: 0.7})

	// Normal traffic data: low values
	normalData := [][]float64{
		{10, 5, 1},
		{12, 6, 2},
		{8, 4, 1},
		{11, 5, 2},
		{9, 5, 1},
	}

	if err := d.Train(normalData); err != nil {
		t.Fatalf("train: %v", err)
	}

	// Normal traffic should have low anomaly score
	score, err := d.Detect([]float64{10, 5, 1})
	if err != nil {
		t.Fatalf("detect: %v", err)
	}
	if score.Value > 0.5 {
		t.Fatalf("expected low anomaly score for normal traffic, got %v", score.Value)
	}

	// Anomalous traffic: high values should score higher than normal
	scoreAnomaly, err := d.Detect([]float64{1000, 500, 100})
	if err != nil {
		t.Fatalf("detect: %v", err)
	}
	if scoreAnomaly.Value < 0 || scoreAnomaly.Value > 1 {
		t.Fatalf("expected score in [0,1], got %v", scoreAnomaly.Value)
	}
	// Score should be non-zero for anomalous traffic with trained model
	if scoreAnomaly.Value == 0 {
		t.Fatal("expected non-zero anomaly score for anomalous traffic")
	}
}

func TestDetectorUntrained(t *testing.T) {
	d := NewDetector(Config{Enabled: true})

	score, err := d.Detect([]float64{10, 5, 1})
	if err != nil {
		t.Fatalf("detect: %v", err)
	}
	if score.Value != 0.5 {
		t.Fatalf("expected neutral score 0.5 for untrained model, got %v", score.Value)
	}
}

func TestDetectorConfig(t *testing.T) {
	c := Config{Enabled: true, AnomalyThreshold: 0.8}
	d := NewDetector(c)

	cfg := d.Config()
	if !cfg.Enabled || cfg.AnomalyThreshold != 0.8 {
		t.Fatal("config not applied correctly")
	}

	d.UpdateConfig(Config{Enabled: false, AnomalyThreshold: 0.5})
	cfg = d.Config()
	if cfg.Enabled || cfg.AnomalyThreshold != 0.5 {
		t.Fatal("config not updated correctly")
	}
}
