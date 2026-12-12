package installer

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func antigravityFixture(t *testing.T, initial string) (HooksOptions, string) {
	t.Helper()
	options := DefaultHooksOptions(writeExecutable(t, filepath.Join(t.TempDir(), "agent-gate")))
	options.HomeDir = t.TempDir()
	options.Providers = []Provider{ProviderAntigravity}
	path := filepath.Join(options.HomeDir, ".gemini", "config", "hooks.json")
	if err := os.MkdirAll(filepath.Dir(path), privateDirMode); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, []byte(initial), privateFileMode); err != nil {
		t.Fatal(err)
	}

	return options, path
}

func TestAntigravityInstallAndRemove(t *testing.T) {
	options, path := antigravityFixture(t, `{"custom":{"Stop":[{"command":"notify"}]}}`)

	for range 2 {
		if err := installHooks(options); err != nil {
			t.Fatal(err)
		}
	}

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var groups map[string]map[string][]lifecycleCommandGroup
	if err := json.Unmarshal(content, &groups); err != nil {
		t.Fatal(err)
	}

	want := options.BinPath + " managed-hook antigravity"

	for _, event := range []string{
		"SessionStart",
		"PreInvocation",
		"PostInvocation",
		"Stop",
		"PreToolUse",
		"PostToolUse",
	} {
		handlers := groups["agent-gate"][event]
		if len(handlers) != 1 {
			t.Fatalf("%s handlers = %v", event, handlers)
		}

		handler := handlers[0]
		if event == "PreToolUse" || event == "PostToolUse" {
			if handler.Matcher != "*" || len(handler.Hooks) != 1 ||
				handler.Hooks[0].Command != want {
				t.Fatalf("%s group = %#v", event, handler)
			}
		} else if handler.Command != want {
			t.Fatalf("%s command = %q, want %q", event, handler.Command, want)
		}
	}

	plan, err := PrepareHookRemoval(options)
	if err != nil {
		t.Fatal(err)
	}

	if err := ApplyHookInstallation(plan); err != nil {
		t.Fatal(err)
	}

	content, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	groups = nil
	if err := json.Unmarshal(content, &groups); err != nil {
		t.Fatal(err)
	}

	hooks := groups["custom"]["Stop"]
	if len(groups) != 1 || len(hooks) != 1 || hooks[0].Command != "notify" {
		t.Fatalf("unexpected hooks after removal: %s", content)
	}
}

func TestAntigravityReinstallPreservesDisabledGroup(t *testing.T) {
	options, path := antigravityFixture(
		t,
		`{
		"agent-gate": {
			"enabled": false,
			"SessionStart": [{"command":"/old/agent-gate managed-hook antigravity"}]
		}
	}`,
	)
	if err := installHooks(options); err != nil {
		t.Fatal(err)
	}

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var groups map[string]map[string]json.RawMessage
	if err := json.Unmarshal(content, &groups); err != nil {
		t.Fatal(err)
	}

	if string(groups["agent-gate"]["enabled"]) != "false" {
		t.Fatalf("reinstall enabled the disabled group: %s", content)
	}

	managed, err := HasManagedLifecycleRegistration(options, ProviderAntigravity)
	if err != nil || managed {
		t.Fatalf("disabled group registration = %v, %v", managed, err)
	}
}

func TestAntigravityRejectsUnrelatedGroupWithSameName(t *testing.T) {
	options, _ := antigravityFixture(t, `{"agent-gate":{"Stop":[{"command":"notify"}]}}`)
	if _, err := PrepareHookInstallation(options); err == nil {
		t.Fatal("install would overwrite an unrelated hook")
	}

	if _, err := PrepareHookRemoval(options); err == nil {
		t.Fatal("removal would delete an unrelated hook")
	}
}
