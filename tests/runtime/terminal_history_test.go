package runtime_test

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTerminalHistory(t *testing.T) {
	cmd := exec.Command("python3", filepath.Join(repoRoot(t), "tests", "runtime", "terminal_history_test.py"), "-v")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("terminal history regression suite: %v\n%s", err, output)
	}
}

func TestManagedLaunchInstallsHistoryBeforeRuntimeOutput(t *testing.T) {
	f := newFixture(t)
	command := f.writeBin("terminal-fixture", `#!/usr/bin/env bash
printf '\033[?1049hmanaged-retired-marker\033[2J\033[Hmanaged-final-marker'
exec sleep 30
`)
	config := f.writeAgentConfig(fmt.Sprintf("runtime:\n  command: %s\n", quoteYAML(command)))
	f.runWithEnv(bootstrapBin(f.root), true, nil, config)
	harness := newRuntimeSessionHarness(t, f, filepath.Join(f.home, "unused.jsonl"))
	// Unlike the resume fixture's diagnostic wrapper, keep stdout connected to
	// the actual pane. Use the same generic exec helper shipped in the image.
	executor := f.writeBin("terminal-exec", "#!/usr/bin/env bash\nexec python3 "+
		shellQuote(filepath.Join(f.root, "runtime", "core", "start-agent-session.py"))+" \"$@\"\n")
	harness.env = append(harness.env, "NVT_AGENT_SESSION_EXEC="+executor)
	harness.start(true)
	deadline := time.Now().Add(5 * time.Second)
	for {
		cmd := exec.Command("bash", filepath.Join(f.root, "runtime", "core", "agent-capture.sh"), "-p")
		cmd.Env = mergedEnv(append(f.env(), harness.env...))
		output, err := cmd.CombinedOutput()
		if err == nil && strings.Contains(string(output), "managed-retired-marker") &&
			strings.Contains(string(output), "managed-final-marker") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("managed launch did not record erased initial output: %v\n%s", err, output)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
