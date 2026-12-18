package main

// v0_9_139_test.go — the streaming tiered CSV rotation
// (rotateCSVTieredStream) must produce EXACTLY the same rotated file as
// the original buffered implementation (rotateCSVTieredBuffered): same
// kept row set, same ts-ordering. The streaming pass holds only the
// group currently being accumulated, so its live heap no longer scales
// with the file — the fix for the GC-mark CPU burn. It also verifies
// the reused field splitter (splitFieldsReuse) is byte-identical to
// strings.Split.

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// writeSynthCSV builds an append-ordered (ts ascending) buckets-style CSV
// spanning every retention tier plus an over-age row, with several
// buckets per timestamp and repeated (addr,bin) rows to exercise
// "keep last per bin". Each payload is unique so kept rows are
// identifiable.
func writeSynthCSV(t *testing.T, path string) {
	t.Helper()
	now := time.Now().Unix()
	addrs := []string{"b1", "b2", "b3"}
	var b strings.Builder
	b.WriteString("collected_ts,addr,payload\n")

	emit := func(ts int64, n int) {
		for i := 0; i < n; i++ {
			for _, a := range addrs {
				b.WriteString(strconv.FormatInt(ts, 10))
				b.WriteByte(',')
				b.WriteString(a)
				b.WriteByte(',')
				b.WriteString("p" + strconv.FormatInt(ts, 10) + "_" + a + "_" + strconv.Itoa(i))
				b.WriteByte('\n')
			}
		}
	}

	// >90d: must be dropped entirely.
	emit(now-100*86400, 2)
	// 30-90d: tier2, 1h bins — repeat within a bin to force keep-last.
	emit(now-40*86400, 1)
	emit(now-40*86400+600, 1)  // same 1h bin as above
	emit(now-40*86400+3900, 1) // next 1h bin
	// 7-30d: tier1, 5min bins.
	emit(now-8*86400, 1)
	emit(now-8*86400+120, 1) // same 5min bin
	emit(now-8*86400+600, 1) // next 5min bin
	// 0-7d: tier0, full resolution — every row kept.
	emit(now-3600, 2)
	emit(now-3600+30, 1)

	if err := os.WriteFile(path, []byte(b.String()), 0644); err != nil {
		t.Fatalf("write synth csv: %v", err)
	}
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return strings.Split(strings.TrimRight(string(data), "\n"), "\n")
}

// TestV0_9_139_StreamMatchesBuffered is the golden test: the streamed
// rotation and the buffered rotation, run on identical input, must keep
// the same rows (compared as a sorted set, so per-bin tie order — which
// is map-iteration order in BOTH implementations — does not matter).
func TestV0_9_139_StreamMatchesBuffered(t *testing.T) {
	dir := t.TempDir()

	streamPath := filepath.Join(dir, "stream.csv")
	bufPath := filepath.Join(dir, "buffered.csv")
	writeSynthCSV(t, streamPath)
	writeSynthCSV(t, bufPath)

	// maxSizeMB=0 disables the size gate so both run on this small file.
	rotateCSVTiered(streamPath, bucketsTieredConfig, 0)
	rotateCSVTieredBuffered(bufPath, bucketsTieredConfig)

	got := readLines(t, streamPath)
	want := readLines(t, bufPath)

	if len(got) != len(want) {
		t.Fatalf("row count differs: stream=%d buffered=%d\ngot=%v", len(got), len(want), got)
	}

	gs := append([]string(nil), got[1:]...)
	ws := append([]string(nil), want[1:]...)
	sort.Strings(gs)
	sort.Strings(ws)
	for i := range gs {
		if gs[i] != ws[i] {
			t.Fatalf("kept-row set differs at %d:\n stream=%q\n buffered=%q", i, gs[i], ws[i])
		}
	}
	if got[0] != want[0] {
		t.Fatalf("header differs: %q vs %q", got[0], want[0])
	}

	// The output must be ts-ascending.
	assertTSSorted(t, got[1:])
	// The dropped (>90d) tier must be gone.
	for _, l := range got[1:] {
		ts, _ := strconv.ParseInt(strings.SplitN(l, ",", 2)[0], 10, 64)
		if ts < time.Now().Unix()-90*86400 {
			t.Fatalf("over-age row survived rotation: %q", l)
		}
	}
}

// TestV0_9_139_KeepLastPerBin verifies the downsampling semantics: for a
// binned tier only the LAST row per (addr, bin) in file order survives.
func TestV0_9_139_KeepLastPerBin(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "b.csv")
	now := time.Now().Unix()

	// Two rows for b1 in the same 5-min bin (tier1); the later must win.
	var b strings.Builder
	b.WriteString("collected_ts,addr,payload\n")
	base := now - 8*86400
	// Align base to a 5-min boundary so both rows share one bin.
	base -= base % 300
	write := func(ts int64, payload string) {
		b.WriteString(strconv.FormatInt(ts, 10) + ",b1," + payload + "\n")
	}
	write(base, "first")
	write(base+60, "second")
	if err := os.WriteFile(path, []byte(b.String()), 0644); err != nil {
		t.Fatal(err)
	}

	rotateCSVTiered(path, bucketsTieredConfig, 0)
	lines := readLines(t, path)
	if len(lines) != 2 {
		t.Fatalf("expected header + 1 kept row, got %d: %v", len(lines), lines)
	}
	if !strings.HasSuffix(lines[1], ",second") {
		t.Fatalf("expected last row per bin (payload=second), got %q", lines[1])
	}
}

// TestV0_9_139_UnsortedFallsBack verifies the sortedness guard: an
// out-of-order CSV makes the stream bail (returns false) and the
// buffered path still produces a ts-sorted, complete result.
func TestV0_9_139_UnsortedFallsBack(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "u.csv")
	now := time.Now().Unix()

	content := "collected_ts,addr,payload\n" +
		strconv.FormatInt(now-3600, 10) + ",b1,a\n" + // newer first …
		strconv.FormatInt(now-8*86400, 10) + ",b1,b\n" + // … then older: out of order
		strconv.FormatInt(now-3600+30, 10) + ",b2,c\n"
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	if rotateCSVTieredStream(path, bucketsTieredConfig) {
		t.Fatal("stream should report failure on out-of-order input")
	}
	// The stream discarded its temp file; run the wrapper (falls back).
	rotateCSVTiered(path, bucketsTieredConfig, 0)
	lines := readLines(t, path)
	if len(lines) != 4 {
		t.Fatalf("fallback lost rows: %v", lines)
	}
	assertTSSorted(t, lines[1:])
}

func TestV0_9_139_SplitFieldsReuse(t *testing.T) {
	cases := []string{
		"a,b,c",
		"a,,c",
		",b,",
		"",
		"abc",
		"a,",
		",",
		"1,2,3,4,5",
	}
	for _, in := range cases {
		var buf []string
		// reuse across two calls to prove the buffer is correctly reset
		first := splitFieldsReuse(buf, in, ',')
		buf = first
		second := splitFieldsReuse(buf, in, ',')
		want := strings.Split(in, ",")
		if len(second) != len(want) {
			t.Fatalf("%q: len %d != %d", in, len(second), len(want))
		}
		for i := range want {
			if second[i] != want[i] {
				t.Fatalf("%q: field %d = %q, want %q", in, i, second[i], want[i])
			}
		}
	}
}

func assertTSSorted(t *testing.T, lines []string) {
	t.Helper()
	var prev int64
	have := false
	for _, l := range lines {
		if l == "" {
			continue
		}
		ts, err := strconv.ParseInt(strings.SplitN(l, ",", 2)[0], 10, 64)
		if err != nil {
			t.Fatalf("bad ts in %q: %v", l, err)
		}
		if have && ts < prev {
			t.Fatalf("output not ts-sorted: %d after %d", ts, prev)
		}
		prev = ts
		have = true
	}
}
