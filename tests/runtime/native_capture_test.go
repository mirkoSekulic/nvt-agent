package runtime_test

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAgentCaptureNativePaneAndScrollback(t *testing.T) {
	socketDir := t.TempDir()
	env := mergedEnv([]string{"TMUX=", "TMUX_TMPDIR=" + socketDir, "HOME=" + socketDir})
	run := func(name string, args ...string) string {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
		return string(out)
	}
	run("tmux", "-f", "/dev/null", "new-session", "-d", "-s", "capture", "-y", "5",
		"i=0; while [ $i -lt 20 ]; do echo row-$i; i=$((i+1)); done; printf visible-end; exec sleep 60")
	t.Cleanup(func() {
		cmd := exec.Command("tmux", "kill-server")
		cmd.Env = env
		_ = cmd.Run()
	})
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(run("tmux", "capture-pane", "-p", "-t", "capture"), "visible-end") {
		if time.Now().After(deadline) {
			t.Fatal("fixture did not render")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if strings.Contains(run("tmux", "capture-pane", "-p", "-t", "capture"), "row-0\n") {
		t.Fatal("first row should have scrolled off screen")
	}
	want := run("tmux", "capture-pane", "-p", "-S", "-", "-t", "capture")
	got := run("bash", filepath.Join(repoRoot(t), "runtime/core/agent-capture.sh"), "-t", "capture", "-n", "1000", "--print")
	if got != want || !strings.Contains(got, "row-0\n") || !strings.Contains(got, "visible-end") {
		t.Fatalf("capture differs from available pane history: %q", got)
	}
}
