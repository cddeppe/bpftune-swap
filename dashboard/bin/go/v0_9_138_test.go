package main

// v0_9_138_test.go — regression tests for the steady-state CPU fix.
//
// v0.9.137 fixed the "100% CPU and stays there" death spiral by raising the
// Go soft memory limit (--mem-limit-mib / GOMEMLIMIT) from 128MiB to 200MiB,
// which sits above the ~140MB live heap. But it also pinned GOGC to 30, and
// GOGC governs GC FREQUENCY: GOGC=30 triggers a GC at ~1.3x live heap vs
// ~1.5x at GOGC=50, so it runs more GCs. On a clean/small-heap setup that
// made v0.9.137 burn noticeably more CPU than v0.9.134 (which used GOGC=50).
// v0.9.138 restores GOGC=50 while keeping the 200MiB limit — v0.9.134's low
// CPU, without the spiral.
//
// Invariants asserted here:
//   - GOGC == 50 (GC frequency / CPU like v0.9.134)
//   - soft memory limit > live heap (spiral-avoidance: the GC goal must be
//     satisfiable, otherwise the runtime GCs back-to-back forever)
//   - soft memory limit < watchdog RSS kill (no kill/restart feedback loop)

import (
	"os"
	"strings"
	"testing"
)

// v0_9_138LiveHeapMiB is the observed steady-state live heap of the collector.
const v0_9_138LiveHeapMiB = 140

func TestV0_9_138_GOGCIsFifty(t *testing.T) {
	if watchdogGOGC != 50 {
		t.Fatalf("watchdogGOGC = %d, want 50 (v0.9.134's value; GOGC=30 raises steady-state GC CPU)", watchdogGOGC)
	}
}

func TestV0_9_138_SoftLimitAboveLiveHeap(t *testing.T) {
	if watchdogHeapLimit <= v0_9_138LiveHeapMiB {
		t.Fatalf("watchdogHeapLimit = %dMiB <= live heap %dMiB — GC goal unsatisfiable, runtime GCs continuously (the death spiral)",
			watchdogHeapLimit, v0_9_138LiveHeapMiB)
	}
}

func TestV0_9_138_SoftLimitBelowWatchdogKill(t *testing.T) {
	// If the soft limit reached the RSS kill, the runtime could ride the
	// heap up to the limit and trip the watchdog's RSS arm repeatedly.
	if watchdogHeapLimit >= watchdogRSSLimit {
		t.Fatalf("watchdogHeapLimit = %dMiB >= watchdogRSSLimit = %dMB — heap could reach the watchdog RSS kill",
			watchdogHeapLimit, watchdogRSSLimit)
	}
}

func TestV0_9_138_GCPercentDrivenByWatchdogConstant(t *testing.T) {
	for _, f := range []string{"main.go", "sqlite.go"} {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Skipf("%s not readable", f)
		}
		s := string(src)
		if !strings.Contains(s, "debug.SetGCPercent(watchdogGOGC)") {
			t.Errorf("%s must call debug.SetGCPercent(watchdogGOGC)", f)
		}
		if strings.Contains(s, "debug.SetGCPercent(30)") {
			t.Errorf("%s still sets debug.SetGCPercent(30) — reintroduces the higher-CPU GOGC=30", f)
		}
	}
}
