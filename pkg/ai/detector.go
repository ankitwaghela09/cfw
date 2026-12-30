package ai

import (
	"fmt"
	"math"
	"sync"
	"time"
)

// AnomalyScore is the anomaly score from the isolation forest model.
type AnomalyScore struct {
	Value     float64   `json:"value"`      // 0.0 (normal) to 1.0 (anomalous)
	Timestamp time.Time `json:"timestamp"`
	Features  []float64 `json:"features"`   // feature values used for scoring
}

// Model is the isolation forest model for anomaly detection.
type Model struct {
	mu         sync.RWMutex
	trees      []*IsolationTree
	featureMin []float64
	featureMax []float64
	trained    bool
}

// IsolationTree is a single isolation tree in the forest.
type IsolationTree struct {
	left        *IsolationTree
	right       *IsolationTree
	splitFeature int
	splitValue   float64
	size         int
}

// NewModel creates a new isolation forest model.
func NewModel() *Model {
	return &Model{
		trees: make([]*IsolationTree, 0),
	}
}

// Train trains the isolation forest on historical traffic data.
func (m *Model) Train(data [][]float64) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if len(data) == 0 {
		return fmt.Errorf("no training data provided")
	}

	numFeatures := len(data[0])
	m.featureMin = make([]float64, numFeatures)
	m.featureMax = make([]float64, numFeatures)

	for j := 0; j < numFeatures; j++ {
		m.featureMin[j] = data[0][j]
		m.featureMax[j] = data[0][j]
	}

	for _, row := range data {
		for j, val := range row {
			if val < m.featureMin[j] {
				m.featureMin[j] = val
			}
			if val > m.featureMax[j] {
				m.featureMax[j] = val
			}
		}
	}

	m.trees = nil
	numTrees := 10
	subsampleSize := 256
	if len(data) < subsampleSize {
		subsampleSize = len(data)
	}

	for i := 0; i < numTrees; i++ {
		subsample := m.subsample(data, subsampleSize)
		tree := m.buildTree(subsample, 0)
		m.trees = append(m.trees, tree)
	}

	m.trained = true
	return nil
}

func (m *Model) subsample(data [][]float64, n int) [][]float64 {
	if n >= len(data) {
		return data
	}
	result := make([][]float64, n)
	copy(result, data[:n])
	return result
}

func (m *Model) buildTree(data [][]float64, depth int) *IsolationTree {
	if len(data) <= 1 || depth >= 10 {
		return &IsolationTree{size: len(data)}
	}

	numFeatures := len(data[0])
	splitFeature := depth % numFeatures
	splitValue := m.featureMin[splitFeature] + (m.featureMax[splitFeature]-m.featureMin[splitFeature])/2

	left := make([][]float64, 0)
	right := make([][]float64, 0)

	for _, row := range data {
		if row[splitFeature] < splitValue {
			left = append(left, row)
		} else {
			right = append(right, row)
		}
	}

	tree := &IsolationTree{
		splitFeature: splitFeature,
		splitValue:   splitValue,
	}

	if len(left) > 0 {
		tree.left = m.buildTree(left, depth+1)
	}
	if len(right) > 0 {
		tree.right = m.buildTree(right, depth+1)
	}

	return tree
}

// Score computes the anomaly score for a feature vector (0.0 = normal, 1.0 = anomalous).
func (m *Model) Score(features []float64) float64 {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if !m.trained {
		return 0.5
	}

	totalPathLength := 0.0
	for _, tree := range m.trees {
		totalPathLength += m.pathLength(tree, features, 0)
	}

	avgPathLength := totalPathLength / float64(len(m.trees))

	n := float64(len(m.trees))
	c := 2*math.Log(n-1) + 0.5772156649 - 2*(n-1)/n
	score := math.Pow(2, -avgPathLength/c)

	if score < 0 {
		score = 0
	}
	if score > 1 {
		score = 1
	}
	return score
}

func (m *Model) pathLength(tree *IsolationTree, features []float64, depth int) float64 {
	if tree.left == nil && tree.right == nil {
		return float64(depth) + m.averagePathLength(tree.size)
	}

	if features[tree.splitFeature] < tree.splitValue && tree.left != nil {
		return m.pathLength(tree.left, features, depth+1)
	}
	if tree.right != nil {
		return m.pathLength(tree.right, features, depth+1)
	}
	return float64(depth) + m.averagePathLength(1)
}

func (m *Model) averagePathLength(n int) float64 {
	if n <= 1 {
		return 1.0
	}
	return 2*math.Log(float64(n-1)) + 0.5772156649 - 2*(float64(n)-1)/float64(n)
}

// Config is the AI/ML detection configuration.
type Config struct {
	Enabled           bool   `json:"enabled"`
	ModelPath         string `json:"model_path"`
	RetrainInterval   int    `json:"retrain_interval"`   // seconds (default 604800 = 1 week)
	AnomalyThreshold  float64 `json:"anomaly_threshold"` // score above which to alert (default 0.7)
}

// Detector is the AI/ML threat detection engine.
type Detector struct {
	mu     sync.RWMutex
	config Config
	model  *Model
}

// NewDetector creates an AI/ML detector.
func NewDetector(config Config) *Detector {
	return &Detector{
		config: config,
		model:  NewModel(),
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
}

// Train trains the model on historical traffic data.
func (d *Detector) Train(data [][]float64) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.model.Train(data)
}

// Detect analyzes traffic features and returns an anomaly score.
func (d *Detector) Detect(features []float64) (*AnomalyScore, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	score := d.model.Score(features)

	return &AnomalyScore{
		Value:     score,
		Timestamp: time.Now(),
		Features:  features,
	}, nil
}

// IsAnomaly reports whether the score exceeds the anomaly threshold.
func (d *Detector) IsAnomaly(score float64) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return score >= d.config.AnomalyThreshold
}
