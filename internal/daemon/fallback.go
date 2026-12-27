package daemon

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/protobuf/proto"

	"goodkind.io/agent-gate/api/daemonpb"
	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/hook"
)

const (
	fallbackName = "hook-fallback"
	fallbackMode = 0o600
	// answerMargin lets the daemon answer at its limit before the client stops.
	answerMargin = time.Second
)

// hookFallback returns the actions of the Rust client without an answer.
//
// The failure policy decides it. When the policy can block such a call, the
// full program applies the policy, because an entry can depend on the tool.
// Otherwise the client allows the call with the answer that the agent expects.
func hookFallback(cfg *config.Config) *daemonpb.HookFallback {
	instructions := make(map[string]*daemonpb.HookInstruction)
	blocks := config.BlocksWithoutAnswer(cfg.FailurePolicies())

	for command, system := range hook.Commands() {
		if blocks {
			instructions[command] = startFullProgram()

			continue
		}

		response := hook.FailOpenResponse(system, "", "", hook.FailOpenReasonDaemonUnavailable)
		instructions[command] = writeAnswer(evaluateHookResponse(response))
	}

	return &daemonpb.HookFallback{
		WaitMs:       (cfg.HookEvaluateTimeout() + answerMargin).Milliseconds(),
		Instructions: instructions,
	}
}

// startHookFallback writes the file now and after each configuration change.
func (s *Server) startHookFallback(ctx context.Context, folder string) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()

	s.fallbackFolder = folder
	if snapshot := s.runtime.Load(); snapshot != nil {
		s.writeHookFallback(ctx, snapshot.cfg)
	}
}

// writeHookFallback saves the file for the Rust client.
//
// Callers must hold cfgMu.
// The client has a built-in answer. A failed write does not stop the daemon.
func (s *Server) writeHookFallback(ctx context.Context, cfg *config.Config) {
	if s.fallbackFolder == "" {
		return
	}

	if err := saveHookFallback(s.fallbackFolder, hookFallback(cfg)); err != nil {
		s.log.WarnContext(ctx, "write hook fallback failed", "err", err)
	}
}

func saveHookFallback(folder string, fallback *daemonpb.HookFallback) error {
	content, err := proto.Marshal(fallback)
	if err != nil {
		return wrapServerError("encode hook fallback", err)
	}

	// A client can read the file at any time. One rename replaces it.
	staged := filepath.Join(folder, "."+fallbackName)
	if err := os.WriteFile(staged, content, fallbackMode); err != nil {
		return wrapServerError("write hook fallback", err)
	}

	slog.Debug("replace hook fallback", "folder", folder)

	return wrapServerError(
		"replace hook fallback",
		os.Rename(staged, filepath.Join(folder, fallbackName)),
	)
}
