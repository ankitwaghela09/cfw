package sandbox

import (
	"testing"
	"time"
)

func mustJob(t *testing.T, id string) *Job {
	t.Helper()
	return &Job{
		ID:        id,
		Name:      id,
		Filename:  "test.exe",
		FileHash:  HashFile([]byte("test content")),
		FileType:  FileTypePE,
		Size:      1024,
		Status:    JobStatusPending,
		Verdict:   VerdictUnknown,
		Score:     0,
		Submitted: time.Now(),
		Enabled:   true,
	}
}

func mustPolicy(t *testing.T, id string) *Policy {
	t.Helper()
	return &Policy{
		ID:      id,
		Name:    id,
		Action:  VerdictMalicious,
		Enabled: true,
	}
}

func TestManagerAddGetRemoveJob(t *testing.T) {
	m := NewManager()

	j := mustJob(t, "job-1")
	if err := m.AddJob(j); err != nil {
		t.Fatalf("add job: %v", err)
	}
	if err := m.AddJob(j); err != ErrDuplicate {
		t.Fatalf("expected ErrDuplicate, got %v", err)
	}
	if m.CountJobs() != 1 {
		t.Fatalf("expected 1 job, got %d", m.CountJobs())
	}

	got, ok := m.GetJob("job-1")
	if !ok || got.ID != "job-1" {
		t.Fatal("expected to get job job-1")
	}

	if err := m.RemoveJob("job-1"); err != nil {
		t.Fatalf("remove job: %v", err)
	}
	if m.CountJobs() != 0 {
		t.Fatalf("expected 0 jobs after removal, got %d", m.CountJobs())
	}
	if err := m.RemoveJob("job-1"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestManagerEnableDisableJob(t *testing.T) {
	m := NewManager()
	j := mustJob(t, "job-1")
	if err := m.AddJob(j); err != nil {
		t.Fatalf("add job: %v", err)
	}

	if err := m.EnableJob("job-1", false); err != nil {
		t.Fatalf("disable job: %v", err)
	}
	got, ok := m.GetJob("job-1")
	if !ok || got.Enabled {
		t.Fatal("expected job disabled")
	}

	if err := m.EnableJob("job-1", true); err != nil {
		t.Fatalf("enable job: %v", err)
	}
	got, _ = m.GetJob("job-1")
	if !got.Enabled {
		t.Fatal("expected job enabled")
	}

	if err := m.EnableJob("missing", true); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestManagerInvalidJob(t *testing.T) {
	m := NewManager()
	j := mustJob(t, "job-1")
	j.Filename = ""
	if err := m.AddJob(j); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for empty filename, got %v", err)
	}

	j.Filename = "test.exe"
	j.FileHash = ""
	if err := m.AddJob(j); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for empty hash, got %v", err)
	}

	j.FileHash = HashFile([]byte("content"))
	j.FileType = "bogus"
	if err := m.AddJob(j); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for bogus file type, got %v", err)
	}
}

func TestHashFile(t *testing.T) {
	h1 := HashFile([]byte("hello"))
	h2 := HashFile([]byte("hello"))
	h3 := HashFile([]byte("world"))
	if h1 != h2 {
		t.Fatal("expected same hash for same content")
	}
	if h1 == h3 {
		t.Fatal("expected different hash for different content")
	}
	if len(h1) != 64 {
		t.Fatalf("expected 64-char hex hash, got %d", len(h1))
	}
}

func TestDetectFileType(t *testing.T) {
	if DetectFileType([]byte("MZ...")) != FileTypePE {
		t.Fatal("expected PE for MZ magic")
	}
	if DetectFileType([]byte{0x7f, 'E', 'L', 'F'}) != FileTypeELF {
		t.Fatal("expected ELF magic")
	}
	if DetectFileType([]byte("%PDF-1.4")) != FileTypePDF {
		t.Fatal("expected PDF magic")
	}
	if DetectFileType([]byte("{\\rtf1")) != FileTypeOffice {
		t.Fatal("expected RTF/Office magic")
	}
	if DetectFileType([]byte("<?xml")) != FileTypeScript {
		t.Fatal("expected script for <?xml")
	}
	if DetectFileType([]byte("abc")) != FileTypeOther {
		t.Fatal("expected other for unknown content")
	}
	if DetectFileType([]byte("")) != FileTypeOther {
		t.Fatal("expected other for empty content")
	}
}

func TestManagerPolicyCRUD(t *testing.T) {
	m := NewManager()
	p := mustPolicy(t, "policy-1")
	if err := m.AddPolicy(p); err != nil {
		t.Fatalf("add policy: %v", err)
	}
	if m.CountPolicies() != 1 {
		t.Fatalf("expected 1 policy, got %d", m.CountPolicies())
	}
	got, ok := m.GetPolicy("policy-1")
	if !ok || got.Action != VerdictMalicious {
		t.Fatal("expected to get policy policy-1")
	}
	if err := m.RemovePolicy("policy-1"); err != nil {
		t.Fatalf("remove policy: %v", err)
	}
	if err := m.RemovePolicy("policy-1"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if err := m.EnablePolicy("missing", true); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestManagerInvalidPolicy(t *testing.T) {
	m := NewManager()
	p := mustPolicy(t, "policy-1")
	p.Action = "bogus"
	if err := m.AddPolicy(p); err != ErrInvalid {
		t.Fatalf("expected ErrInvalid for bogus action, got %v", err)
	}
}

func TestSubmitFileCreatesJob(t *testing.T) {
	m := NewManager()

	job, err := m.SubmitFile("test.exe", []byte("MZ content"))
	if err != nil {
		t.Fatalf("submit file: %v", err)
	}
	if job.Status != JobStatusPending {
		t.Fatalf("expected pending, got %s", job.Status)
	}
	if job.Verdict != VerdictUnknown {
		t.Fatalf("expected unknown verdict, got %s", job.Verdict)
	}
	if job.FileHash != HashFile([]byte("MZ content")) {
		t.Fatal("expected file hash match")
	}
	if job.FileType != FileTypePE {
		t.Fatalf("expected PE file type, got %s", job.FileType)
	}

	got, ok := m.GetJob(job.ID)
	if !ok || got.ID != job.ID {
		t.Fatal("expected to retrieve submitted job")
	}
}

func TestSubmitFileAppliesPolicy(t *testing.T) {
	m := NewManager()
	p := mustPolicy(t, "policy-1")
	p.FileTypes = []string{"pe"}
	p.Action = VerdictMalicious
	if err := m.AddPolicy(p); err != nil {
		t.Fatalf("add policy: %v", err)
	}

	job, err := m.SubmitFile("malware.exe", []byte("MZ content"))
	if err != nil {
		t.Fatalf("submit file: %v", err)
	}
	if job.Status != JobStatusCompleted {
		t.Fatalf("expected completed, got %s", job.Status)
	}
	if job.Verdict != VerdictMalicious {
		t.Fatalf("expected malicious verdict from policy, got %s", job.Verdict)
	}
}

func TestSubmitFileSizeLimit(t *testing.T) {
	m := NewManager()
	p := mustPolicy(t, "policy-1")
	p.FileTypes = []string{"pe"}
	p.Action = VerdictMalicious
	p.MaxSize = 100 // small limit
	if err := m.AddPolicy(p); err != nil {
		t.Fatalf("add policy: %v", err)
	}

	// File larger than max size -> no policy match -> default pending
	bigContent := make([]byte, 200)
	job, err := m.SubmitFile("big.exe", bigContent)
	if err != nil {
		t.Fatalf("submit file: %v", err)
	}
	if job.Status != JobStatusPending {
		t.Fatalf("expected pending when file exceeds max size, got %s", job.Status)
	}
	if job.Verdict != VerdictUnknown {
		t.Fatalf("expected unknown verdict when no policy matches, got %s", job.Verdict)
	}
}

func TestCompleteJob(t *testing.T) {
	m := NewManager()
	j := mustJob(t, "job-1")
	if err := m.AddJob(j); err != nil {
		t.Fatalf("add job: %v", err)
	}

	if err := m.CompleteJob("job-1", VerdictClean, 10, "https://sandbox.example.com/report/1"); err != nil {
		t.Fatalf("complete job: %v", err)
	}
	got, ok := m.GetJob("job-1")
	if !ok || got.Status != JobStatusCompleted {
		t.Fatalf("expected completed status, got %s", got.Status)
	}
	if got.Verdict != VerdictClean {
		t.Fatalf("expected clean verdict, got %s", got.Verdict)
	}
	if got.Score != 10 {
		t.Fatalf("expected score 10, got %d", got.Score)
	}
	if got.ReportURL != "https://sandbox.example.com/report/1" {
		t.Fatalf("expected report url, got %s", got.ReportURL)
	}
	if got.Completed.IsZero() {
		t.Fatal("expected completed time set")
	}

	// Completing again should error
	if err := m.CompleteJob("job-1", VerdictClean, 0, ""); err == nil {
		t.Fatal("expected error completing already completed job")
	}
}

func TestFailJob(t *testing.T) {
	m := NewManager()
	j := mustJob(t, "job-1")
	if err := m.AddJob(j); err != nil {
		t.Fatalf("add job: %v", err)
	}

	if err := m.FailJob("job-1", "analysis timeout"); err != nil {
		t.Fatalf("fail job: %v", err)
	}
	got, ok := m.GetJob("job-1")
	if !ok || got.Status != JobStatusFailed {
		t.Fatalf("expected failed status, got %s", got.Status)
	}
	if got.Error != "analysis timeout" {
		t.Fatalf("expected error 'analysis timeout', got %q", got.Error)
	}

	if err := m.FailJob("missing", "err"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestIsMalicious(t *testing.T) {
	m := NewManager()
	j := mustJob(t, "job-1")
	j.Verdict = VerdictMalicious
	j.Status = JobStatusCompleted
	if err := m.AddJob(j); err != nil {
		t.Fatalf("add job: %v", err)
	}

	malicious, ok := m.IsMalicious("job-1")
	if !ok || !malicious {
		t.Fatal("expected job-1 to be malicious")
	}

	malicious, ok = m.IsMalicious("missing")
	if ok || malicious {
		t.Fatal("expected not malicious / not found for missing job")
	}
}

func TestVerdictFor(t *testing.T) {
	m := NewManager()
	j := mustJob(t, "job-1")
	j.Verdict = VerdictSuspicious
	if err := m.AddJob(j); err != nil {
		t.Fatalf("add job: %v", err)
	}

	v, ok := m.VerdictFor("job-1")
	if !ok || v != VerdictSuspicious {
		t.Fatalf("expected suspicious verdict, got %s ok=%v", v, ok)
	}

	v, ok = m.VerdictFor("missing")
	if ok || v != VerdictUnknown {
		t.Fatalf("expected unknown verdict / not found for missing, got %s ok=%v", v, ok)
	}
}

func TestJobsByVerdict(t *testing.T) {
	m := NewManager()
	j1 := mustJob(t, "job-1")
	j1.Verdict = VerdictMalicious
	j2 := mustJob(t, "job-2")
	j2.Verdict = VerdictClean
	j3 := mustJob(t, "job-3")
	j3.Verdict = VerdictMalicious
	for _, j := range []*Job{j1, j2, j3} {
		if err := m.AddJob(j); err != nil {
			t.Fatalf("add job: %v", err)
		}
	}

	malicious := m.JobsByVerdict(VerdictMalicious)
	if len(malicious) != 2 {
		t.Fatalf("expected 2 malicious jobs, got %d", len(malicious))
	}
	clean := m.JobsByVerdict(VerdictClean)
	if len(clean) != 1 {
		t.Fatalf("expected 1 clean job, got %d", len(clean))
	}
	unknown := m.JobsByVerdict(VerdictUnknown)
	if len(unknown) != 0 {
		t.Fatalf("expected 0 unknown jobs, got %d", len(unknown))
	}
}

func TestListJobsSorted(t *testing.T) {
	m := NewManager()
	for _, id := range []string{"c", "a", "b"} {
		j := mustJob(t, id)
		if err := m.AddJob(j); err != nil {
			t.Fatalf("add job: %v", err)
		}
	}
	list := m.ListJobs()
	ids := []string{list[0].ID, list[1].ID, list[2].ID}
	if ids[0] != "a" || ids[1] != "b" || ids[2] != "c" {
		t.Fatalf("expected sorted order a,b,c got %v", ids)
	}
}

func TestListPoliciesSorted(t *testing.T) {
	m := NewManager()
	for _, id := range []string{"c", "a", "b"} {
		p := mustPolicy(t, id)
		if err := m.AddPolicy(p); err != nil {
			t.Fatalf("add policy: %v", err)
		}
	}
	list := m.ListPolicies()
	ids := []string{list[0].ID, list[1].ID, list[2].ID}
	if ids[0] != "a" || ids[1] != "b" || ids[2] != "c" {
		t.Fatalf("expected sorted order a,b,c got %v", ids)
	}
}

func TestVerdictString(t *testing.T) {
	if VerdictMalicious.String() != "malicious" {
		t.Fatalf("expected 'malicious', got %s", VerdictMalicious.String())
	}
	if VerdictClean.String() != "clean" {
		t.Fatalf("expected 'clean', got %s", VerdictClean.String())
	}
}
