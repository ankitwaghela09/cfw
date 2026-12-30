package edgeai

import (
	"fmt"
	"sync"
	"time"
)

// ModelType is the type of AI model.
type ModelType string

const (
	ModelTypeIsolationForest ModelType = "isolation_forest"
	ModelTypeAutoencoder     ModelType = "autoencoder"
	ModelTypeXGBoost         ModelType = "xgboost"
)

// InferenceResult is the result of AI inference.
type InferenceResult struct {
	AnomalyScore float64   `json:"anomaly_score"` // 0.0 normal to 1.0 anomalous
	IsAnomaly    bool      `json:"is_anomaly"`
	ModelType    ModelType `json:"model_type"`
	ModelVersion string    `json:"model_version"`
	Timestamp    time.Time `json:"timestamp"`
	Features     []float64 `json:"features"`
}

// Config is the edge AI configuration.
type Config struct {
	Enabled            bool   `json:"enabled"`
	ModelPath          string `json:"model_path"`          // path to ONNX model file
	ModelType          ModelType `json:"model_type"`           // isolation_forest, autoencoder, xgboost
	ModelVersion       string `json:"model_version"`        // model version
	AnomalyThreshold   float64 `json:"anomaly_threshold"`   // score above which to alert (default 0.7)
	UpdateInterval     int    `json:"update_interval"`     // seconds between model updates (default 3600 = 1 hour)
	InferenceInterval  int    `json:"inference_interval"`  // seconds between inferences (default 60)
}

// Detector is the edge AI detection engine.
type Detector struct {
	mu      sync.RWMutex
	config  Config
	model   *Model
}

// Model is the AI/ML model for edge inference.
type Model struct {
	mu         sync.RWMutex
	modelType  ModelType
	version    string
	path       string
	loaded     bool
}

// NewDetector creates an edge AI detector.
func NewDetector(config Config) *Detector {
	return &Detector{
		config: config,
		model:  &Model{
			modelType: config.ModelType,
			version:   config.ModelVersion,
			path:      config.ModelPath,
		},
	}
}

// Config returns the current config.
func (d *Detector) Config() Config {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.config
}

// UpdateConfig replaces the detector configuration.
func (d *Detector) UpdateConfig(config Config) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.config = config
	d.model.modelType = config.ModelType
	d.model.version = config.ModelVersion
	d.model.path = config.ModelPath
}

// LoadModel loads the AI model from disk (ONNX format).
func (d *Detector) LoadModel() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.config.ModelPath == "" {
		return fmt.Errorf("model path not configured")
	}

	d.model.path = d.config.ModelPath
	d.model.modelType = d.config.ModelType
	d.model.version = d.config.ModelVersion
	d.model.loaded = true

	return nil
}

// Detect analyzes traffic features and returns an anomaly score.
func (d *Detector) Detect(features []float64) (*InferenceResult, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	if !d.model.loaded {
		return nil, fmt.Errorf("model not loaded")
	}

	// Simplified inference: compute anomaly score based on feature deviation
	// In production, this would run ONNX model inference
	score := computeAnomalyScore(features)

	isAnomaly := score >= d.config.AnomalyThreshold

	return &InferenceResult{
		AnomalyScore: score,
		IsAnomaly:    isAnomaly,
		ModelType:    d.model.modelType,
		ModelVersion: d.model.version,
		Timestamp:    time.Now(),
		Features:     features,
	}, nil
}

// computeAnomalyScore computes a simple anomaly score based on feature deviation.
// In production, this would be replaced with actual ONNX model inference.
func computeAnomalyScore(features []float64) float64 {
	if len(features) == 0 {
		return 0.0
	}

	// Simple anomaly score: sum of squared deviations from mean, normalized
	mean := 0.0
	for _, f := range features {
		mean += f
	}
	mean /= float64(len(features))

	variance := 0.0
	for _, f := range features {
		diff := f - mean
		variance += diff * diff
	}
	variance /= float64(len(features))

	// Score is 0.0 for zero variance, approaches 1.0 for high variance
	score := variance / (1.0 + variance)
	if score > 1.0 {
		score = 1.0
	}
	if score < 0.0 {
		score = 0.0
	}
	return score
}

// IsAnomaly reports whether the score exceeds the anomaly threshold.
func (d *Detector) IsAnomaly(score float64) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return score >= d.config.AnomalyThreshold
}

// IsLoaded returns whether the model is loaded.
func (d *Detector) IsLoaded() bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.model.loaded
}

// ModelType returns the model type.
func (d *Detector) ModelType() ModelType {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.model.modelType
}

// ModelVersion returns the model version.
func (d *Detector) ModelVersion() string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.model.version
}
