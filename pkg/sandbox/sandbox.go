package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"sync"
	"time"
)

// ErrNotFound is returned when a job or policy does not exist.
var ErrNotFound = errors.New("not found")

// ErrDuplicate is returned when a job ID already exists.
var ErrDuplicate = errors.New("duplicate id")

// ErrInvalid is returned when a job or policy fails validation.
var ErrInvalid = errors.New("invalid sandbox config")

// JobStatus is the status of a sandbox analysis job.
type JobStatus string

const (
	JobStatusPending   JobStatus = "pending"
	JobStatusRunning   JobStatus = "running"
	JobStatusCompleted JobStatus = "completed"
	JobStatusFailed    JobStatus = "failed"
)

// Verdict is the sandbox analysis verdict.
type Verdict string

const (
	VerdictClean      Verdict = "clean"
	VerdictMalicious  Verdict = "malicious"
	VerdictSuspicious Verdict = "suspicious"
	VerdictUnknown    Verdict = "unknown"
)

// FileType is the type of file submitted for analysis.
type FileType string

const (
	FileTypePE    FileType = "pe"
	FileTypeELF   FileType = "elf"
	FileTypePDF   FileType = "pdf"
	FileTypeOffice FileType = "office"
	FileTypeScript FileType = "script"
	FileTypeOther  FileType = "other"
)

// Job is a sandbox analysis job for a submitted file.
type Job struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Filename  string     `json:"filename"`     // original file name
	FileHash  string     `json:"file_hash"`    // sha256 of file content
	FileType  FileType   `json:"file_type"`    // pe, elf, pdf, office, script, other
	Size      int64      `json:"size"`         // file size in bytes
	Status    JobStatus  `json:"status"`       // pending, running, completed, failed
	Verdict   Verdict    `json:"verdict"`      // clean, malicious, suspicious, unknown
	Score     int        `json:"score"`        // risk score 0-100
	Submitted time.Time  `json:"submitted"`    // submission time
	Completed time.Time  `json:"completed"`    // completion time
	ReportURL string     `json:"report_url"`   // link to full sandbox report
	Error     string     `json:"error"`        // error message if failed
	Enabled   bool       `json:"enabled"`      // job enabled flag
}

// Validate checks the Job fields.
func (j *Job) Validate() error {
	if j.ID == "" {
		return errors.New("id required")
	}
	if j.Filename == "" {
		return errors.New("filename required")
	}
	if j.FileHash == "" {
		return errors.New("file_hash required")
	}
	switch j.FileType {
	case FileTypePE, FileTypeELF, FileTypePDF, FileTypeOffice, FileTypeScript, FileTypeOther:
	default:
		return errors.New("invalid file_type")
	}
	if j.Size < 0 {
		return errors.New("size must not be negative")
	}
	return nil
}

// HashFile computes the sha256 hex digest of file content.
func HashFile(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// DetectFileType guesses the file type from content magic bytes.
func DetectFileType(content []byte) FileType {
	if len(content) < 2 {
		return FileTypeOther
	}
	switch {
	case content[0] == 'M' && content[1] == 'Z':
		return FileTypePE
	case len(content) >= 4 && content[0] == 0x7f && content[1] == 'E' && content[2] == 'L' && content[3] == 'F':
		return FileTypeELF
	case len(content) >= 5 && string(content[:5]) == "%PDF-":
		return FileTypePDF
	case content[0] == '{' && len(content) >= 6 && string(content[:6]) == "{\\rtf1":
		return FileTypeOffice
	case content[0] == '<' && (content[1] == '?' || content[1] == '!' || (content[1] >= 'a' && content[1] <= 'z')):
		return FileTypeScript
	default:
		return FileTypeOther
	}
}

// Policy is a sandbox analysis policy applied to files matching criteria.
type Policy struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	FileTypes  []string `json:"file_types"`   // file types to submit (empty = all)
	MaxSize    int64    `json:"max_size"`     // max file size to submit (0 = unlimited)
	Action     Verdict  `json:"action"`       // action on malicious/suspicious verdict
	Enabled    bool     `json:"enabled"`
}

// Validate checks the Policy fields.
func (p *Policy) Validate() error {
	if p.ID == "" {
		return errors.New("id required")
	}
	switch p.Action {
	case VerdictClean, VerdictMalicious, VerdictSuspicious, VerdictUnknown:
	default:
		return errors.New("invalid action verdict")
	}
	if p.MaxSize < 0 {
		return errors.New("max_size must not be negative")
	}
	return nil
}

// Manager holds sandbox jobs and analysis policies.
type Manager struct {
	mu     sync.RWMutex
	jobs   map[string]*Job
	policies map[string]*Policy
}

// NewManager creates an empty sandbox manager.
func NewManager() *Manager {
	return &Manager{
		jobs:     make(map[string]*Job),
		policies: make(map[string]*Policy),
	}
}

// ---- Job CRUD ----

// AddJob adds a sandbox analysis job. Returns ErrDuplicate if ID exists, ErrInvalid if invalid.
func (m *Manager) AddJob(j *Job) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := j.Validate(); err != nil {
		return ErrInvalid
	}
	if _, exists := m.jobs[j.ID]; exists {
		return ErrDuplicate
	}
	m.jobs[j.ID] = j
	return nil
}

// RemoveJob removes a job by ID. Returns ErrNotFound if missing.
func (m *Manager) RemoveJob(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.jobs[id]; !exists {
		return ErrNotFound
	}
	delete(m.jobs, id)
	return nil
}

// EnableJob enables or disables a job. Returns ErrNotFound if missing.
func (m *Manager) EnableJob(id string, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	j, exists := m.jobs[id]
	if !exists {
		return ErrNotFound
	}
	j.Enabled = enabled
	return nil
}

// GetJob returns a job by ID. Returns (nil, false) if missing.
func (m *Manager) GetJob(id string) (*Job, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	j, exists := m.jobs[id]
	return j, exists
}

// ListJobs returns all jobs sorted by ID.
func (m *Manager) ListJobs() []*Job {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*Job, 0, len(m.jobs))
	for _, j := range m.jobs {
		out = append(out, j)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CountJobs returns the number of jobs.
func (m *Manager) CountJobs() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.jobs)
}

// ---- Policy CRUD ----

// AddPolicy adds a sandbox analysis policy. Returns ErrDuplicate if ID exists, ErrInvalid if invalid.
func (m *Manager) AddPolicy(p *Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if err := p.Validate(); err != nil {
		return ErrInvalid
	}
	if _, exists := m.policies[p.ID]; exists {
		return ErrDuplicate
	}
	m.policies[p.ID] = p
	return nil
}

// RemovePolicy removes a policy by ID. Returns ErrNotFound if missing.
func (m *Manager) RemovePolicy(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.policies[id]; !exists {
		return ErrNotFound
	}
	delete(m.policies, id)
	return nil
}

// EnablePolicy enables or disables a policy. Returns ErrNotFound if missing.
func (m *Manager) EnablePolicy(id string, enabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	p, exists := m.policies[id]
	if !exists {
		return ErrNotFound
	}
	p.Enabled = enabled
	return nil
}

// GetPolicy returns a policy by ID. Returns (nil, false) if missing.
func (m *Manager) GetPolicy(id string) (*Policy, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	p, exists := m.policies[id]
	return p, exists
}

// ListPolicies returns all policies sorted by ID.
func (m *Manager) ListPolicies() []*Policy {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]*Policy, 0, len(m.policies))
	for _, p := range m.policies {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// CountPolicies returns the number of policies.
func (m *Manager) CountPolicies() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.policies)
}

// ---- Analysis ----

// SubmitFile registers a file for sandbox analysis, applying matching policies.
// Returns the created job. If no policy matches, a default pending job is created.
func (m *Manager) SubmitFile(filename string, content []byte) (*Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	fileHash := HashFile(content)
	fileType := DetectFileType(content)
	size := int64(len(content))

	// Find matching policy (first match wins, policy order not enforced here).
	var matched *Policy
	for _, p := range m.policies {
		if !p.Enabled {
			continue
		}
		if len(p.FileTypes) > 0 {
			match := false
			for _, ft := range p.FileTypes {
				if string(fileType) == ft {
					match = true
					break
				}
			}
			if !match {
				continue
			}
		}
		if p.MaxSize > 0 && size > p.MaxSize {
			continue
		}
		matched = p
		break
	}

	job := &Job{
		ID:        fileHash,
		Name:      filename,
		Filename:  filename,
		FileHash:  fileHash,
		FileType:  fileType,
		Size:      size,
		Status:    JobStatusPending,
		Verdict:   VerdictUnknown,
		Score:     0,
		Submitted: time.Now(),
		Enabled:   true,
	}

	// Apply policy action if configured.
	if matched != nil && matched.Action != VerdictUnknown {
		job.Verdict = matched.Action
		job.Status = JobStatusCompleted
		job.Completed = time.Now()
	}

	m.jobs[job.ID] = job
	return job, nil
}

// CompleteJob marks a job as completed with a verdict and score.
func (m *Manager) CompleteJob(id string, verdict Verdict, score int, reportURL string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	j, exists := m.jobs[id]
	if !exists {
		return ErrNotFound
	}
	if j.Status == JobStatusCompleted {
		return errors.New("job already completed")
	}
	j.Status = JobStatusCompleted
	j.Verdict = verdict
	j.Score = score
	j.ReportURL = reportURL
	j.Completed = time.Now()
	return nil
}

// FailJob marks a job as failed with an error message.
func (m *Manager) FailJob(id string, errMsg string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	j, exists := m.jobs[id]
	if !exists {
		return ErrNotFound
	}
	j.Status = JobStatusFailed
	j.Error = errMsg
	j.Completed = time.Now()
	return nil
}

// IsMalicious reports whether the job for the given file hash has a malicious verdict.
func (m *Manager) IsMalicious(fileHash string) (bool, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	j, exists := m.jobs[fileHash]
	if !exists {
		return false, false
	}
	return j.Verdict == VerdictMalicious, true
}

// VerdictFor returns the verdict for the given file hash.
func (m *Manager) VerdictFor(fileHash string) (Verdict, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	j, exists := m.jobs[fileHash]
	if !exists {
		return VerdictUnknown, false
	}
	return j.Verdict, true
}

// JobsByVerdict returns all jobs with the given verdict.
func (m *Manager) JobsByVerdict(verdict Verdict) []*Job {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var out []*Job
	for _, j := range m.jobs {
		if j.Verdict == verdict {
			out = append(out, j)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// String returns a human-readable verdict string.
func (v Verdict) String() string {
	return string(v)
}
