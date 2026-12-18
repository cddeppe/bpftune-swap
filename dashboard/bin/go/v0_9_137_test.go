package main

// v0_9_137_test.go — regression tests for the two v0.9.137 fixes.
//
// 1. DASHBOARD VERSION ACCURACY.
//    The dashboard's `dash_version` field (collect.go) comes from
//    dashVersion(). It reported "0.9.5" on every install regardless of the
//    running binary. Root cause: the release builder injected a HARDCODED
//    `-ldflags "-X main.dashVersionStr=0.9.5"` (scripts/build-and-stage.sh),
//    and the old dashVersion() returned that build-time override before
//    anything else. Verified against the shipped v0.9.136 asset: `-version`
//    prints v0.9.136, yet the binary still carried the string "0.9.5".
//    dashVersion() must now report the compiled-in collectorVersion, which
//    is bumped every release and matches -version.
//
// 2. GC TUNING (the "100% CPU and stays there" burn).
//    main.go used to set GOGC=50 while the Go soft memory limit
//    (--mem-limit-mib) defaulted to 128MiB. At ~140MB live heap the GOGC=50
//    heap goal is ~210MB, which a 128MiB soft limit can never satisfy, so
//    the runtime ran GC back-to-back forever (runtime.scanobject pegs a
//    core). Both GOGC and the soft-limit default must agree with the
//    watchdog constants (watchdogGOGC=30, watchdogHeapLimit=200MiB).
//
// These assert behaviour/source SHAPE, not literal version strings, so a
// future version bump does not break them.

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// ============================================================================
// 1. dashVersion() reports the compiled-in collector version
// ============================================================================

func TestV0_9_137_DashVersionMatchesCollectorVersion(t *testing.T) {
	if collectorVersion == "" {
		t.Fatal("collectorVersion is empty — dashVersion cannot report an accurate version")
	}
	got := dashVersion()
	want := strings.TrimPrefix(collectorVersion, "v")
	if got != want {
		t.Fatalf("dashVersion() = %q, want %q (must be the compiled-in collectorVersion, not a stale git tag)", got, want)
	}
	if strings.HasPrefix(got, "v") {
		t.Errorf("dashVersion() = %q still carries a leading 'v' (should be trimmed)", got)
	}
}

// A stale build-time ldflags override must NOT win over collectorVersion —
// this is exactly the bug that made every dashboard report "0.9.5".
func TestV0_9_137_StaleLdflagsOverrideCannotWin(t *testing.T) {
	orig := dashVersionStr
	defer func() { dashVersionStr = orig }()

	dashVersionStr = "0.9.5" // the historically hardcoded value
	got := dashVersion()
	want := strings.TrimPrefix(collectorVersion, "v")
	if got != want {
		t.Fatalf("with dashVersionStr=%q, dashVersion() = %q, want %q (compiled-in version must take precedence)", dashVersionStr, got, want)
	}
	if got == "0.9.5" {
		t.Fatal("dashVersion() returned the stale ldflags value — the accuracy fix regressed")
	}
}

// The build script must not bake a hardcoded stale dash_version.
func TestV0_9_137_BuildScriptDoesNotHardcodeVersion(t *testing.T) {
	// tests run from <repo>/dashboard/bin/go, so the script is three
	// levels up at <repo>/scripts/build-and-stage.sh.
	var src []byte
	var err error
	for _, p := range []string{"../../../scripts/build-and-stage.sh", "../../scripts/build-and-stage.sh", "../scripts/build-and-stage.sh"} {
		if src, err = os.ReadFile(p); err == nil {
			break
		}
	}
	if err != nil {
		t.Skip("build-and-stage.sh not readable")
	}
	s := string(src)
	if strings.Contains(s, "dashVersionStr=0.9.5") {
		t.Error("build-and-stage.sh still hardcodes dashVersionStr=0.9.5")
	}
	if !strings.Contains(s, "DASH_VER") {
		t.Error("build-and-stage.sh should derive the version (DASH_VER) instead of hardcoding it")
	}
}

func TestV0_9_137_CollectorVersionLooksLikeSemver(t *testing.T) {
	rx := regexp.MustCompile(`^v\d+\.\d+\.\d+$`)
	if !rx.MatchString(collectorVersion) {
		t.Fatalf("collectorVersion = %q, want v<major>.<minor>.<patch>", collectorVersion)
	}
}

// ============================================================================
// 2. GC tuning must agree with the watchdog constants
// ============================================================================

func TestV0_9_137_MainGoGCMatchesWatchdog(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Skip("main.go not readable")
	}
	s := string(src)

	// GOGC must be driven by watchdogGOGC, not a bare literal.
	if !strings.Contains(s, "debug.SetGCPercent(watchdogGOGC)") {
		t.Error("main.go must call debug.SetGCPercent(watchdogGOGC)")
	}
	if strings.Contains(s, "debug.SetGCPercent(50)") {
		t.Error("main.go still sets debug.SetGCPercent(50) — that reintroduces the unreachable-heap-goal GC burn")
	}
	if !strings.Contains(s, `os.Setenv("GOGC", fmt.Sprintf("%d", watchdogGOGC))`) {
		t.Error(`main.go must set GOGC from watchdogGOGC, not a literal`)
	}
	if strings.Contains(s, `os.Setenv("GOGC", "50")`) {
		t.Error(`main.go still hardcodes os.Setenv("GOGC", "50")`)
	}

	// The soft memory limit default must be the watchdog's heap limit
	// (200MiB), i.e. above the GOGC heap goal — never the old 128MiB.
	if !strings.Contains(s, `flag.Int("mem-limit-mib", watchdogHeapLimit,`) {
		t.Error("main.go: --mem-limit-mib default must be watchdogHeapLimit (200MiB), not a literal")
	}
	if !strings.Contains(s, "debug.SetMemoryLimit(int64(*memLimitFlag) * 1024 * 1024)") {
		t.Error("main.go must apply the soft memory limit from --mem-limit-mib")
	}
	if watchdogHeapLimit <= 0 {
		t.Fatalf("watchdogHeapLimit = %d, must be positive", watchdogHeapLimit)
	}
}

func TestV0_9_137_SQLiteGoGCMatchesWatchdog(t *testing.T) {
	src, err := os.ReadFile("sqlite.go")
	if err != nil {
		t.Skip("sqlite.go not readable")
	}
	s := string(src)

	if !strings.Contains(s, "debug.SetGCPercent(watchdogGOGC)") {
		t.Error("sqlite.go initSQLite must call debug.SetGCPercent(watchdogGOGC)")
	}
	if strings.Contains(s, "debug.SetGCPercent(50)") {
		t.Error("sqlite.go still sets debug.SetGCPercent(50) — inconsistent with the watchdog")
	}
}

// The soft limit must be reachable: 1 + GOGC/100 of a ~140MB live heap
// must stay under watchdogHeapLimit. This is the numeric heart of the bug.
func TestV0_9_137_HeapGoalReachableUnderLimit(t *testing.T) {
	const liveHeapMiB = 140
	goal := float64(liveHeapMiB) * (1.0 + float64(watchdogGOGC)/100.0)
	if goal >= float64(watchdogHeapLimit) {
		t.Fatalf("GOGC heap goal (%.0fMiB at GOGC=%d, live=%dMiB) >= soft limit (%dMiB) — runtime would GC continuously",
			goal, watchdogGOGC, liveHeapMiB, watchdogHeapLimit)
	}
	t.Logf("OK heap goal %.0fMiB < soft limit %dMiB (GC does not run back-to-back)", goal, watchdogHeapLimit)
}
