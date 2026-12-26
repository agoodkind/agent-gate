// Package spawnsmoke replays a recorded hook payload through the daemon for
// local smoke testing of the evaluation path.
package spawnsmoke

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	agconfig "goodkind.io/agent-gate/internal/config"
)

const (
	defaultProbeUpperBound = 8 * 1024 * 1024
	defaultProbeStep       = 64 * 1024
	defaultPayloadKind     = "beforeSubmitPrompt"
	defaultGenerateBytes   = 0
	exitUsage              = 2
	combinedSplitParts     = 2
	midpointDivisor        = 2
	socketWaitTimeout      = 5 * time.Second
	socketDialTimeout      = 200 * time.Millisecond
	socketPollInterval     = 50 * time.Millisecond
	loremParagraph         = "Lorem ipsum dolor sit amet, consectetur adipiscing elit. " +
		"Sed do eiusmod tempor incididunt ut labore et dolore magna aliqua. " +
		"Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris nisi ut " +
		"aliquip ex ea commodo consequat. " +
		"Duis aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu " +
		"fugiat nulla pariatur. " +
		"Excepteur sint occaecat cupidatat non proident, sunt in culpa qui officia " +
		"deserunt mollit anim id est laborum.\n\n"
)

var (
	errMissingInput     = errors.New("missing input source: set -input-file or -generate-bytes")
	errConflictingInput = errors.New(
		"choose only one input source: -input-file or -generate-bytes",
	)
	errNegativeGenerate   = errors.New("-generate-bytes must be zero or positive")
	errNonPositiveUpper   = errors.New("-probe-upper-bound must be positive")
	errNonPositiveStep    = errors.New("-probe-step must be positive")
	errEmptyTarget        = errors.New("target binary path is empty")
	errTargetIsDirectory  = errors.New("is a directory")
	errUnsupportedPayload = errors.New("unsupported payload kind")
	spawnSmokeNow         = time.Now
)

type socketTimeoutError struct {
	path string
}

func (err socketTimeoutError) Error() string {
	return "timed out waiting for daemon socket " + err.path
}

type payloadKind string

const (
	payloadKindBeforeReadFile     payloadKind = "beforeReadFile"
	payloadKindBeforeSubmitPrompt payloadKind = "beforeSubmitPrompt"
	payloadKindPreToolUse         payloadKind = "preToolUse"
)

type config struct {
	targetBinary    string
	inputFile       string
	generateBytes   int
	payloadKind     string
	argvPadBytes    int
	envPadBytes     int
	probeEnv        bool
	probeArgv       bool
	probeCombined   bool
	probeUpperBound int
	probeStep       int
}

type report struct {
	TargetBinary string        `json:"target_binary"`
	InputFile    string        `json:"input_file"`
	InputMode    string        `json:"input_mode"`
	InputBytes   int           `json:"input_bytes"`
	PayloadKind  string        `json:"payload_kind"`
	PayloadBytes int           `json:"payload_bytes"`
	Baseline     runResult     `json:"baseline"`
	Probes       []probeReport `json:"probes"`
}

type probeReport struct {
	Name      string    `json:"name"`
	LowOK     int       `json:"low_ok_bytes"`
	HighFail  int       `json:"high_fail_bytes"`
	LastOK    runResult `json:"last_ok"`
	FirstFail runResult `json:"first_fail"`
}

type runResult struct {
	OK              bool   `json:"ok"`
	ArgvPadBytes    int    `json:"argv_pad_bytes"`
	EnvPadBytes     int    `json:"env_pad_bytes"`
	ElapsedMS       int64  `json:"elapsed_ms"`
	StdoutBytes     int    `json:"stdout_bytes"`
	StderrBytes     int    `json:"stderr_bytes"`
	ExitCode        int    `json:"exit_code"`
	ErrorKind       string `json:"error_kind"`
	ErrorMessage    string `json:"error_message"`
	ResponseSnippet string `json:"response_snippet"`
}

type padScenario struct {
	argvPadBytes int
	envPadBytes  int
}

type smokePayload struct {
	ConversationID string              `json:"conversation_id"`
	GenerationID   string              `json:"generation_id"`
	SessionID      string              `json:"session_id"`
	Model          string              `json:"model"`
	CursorVersion  string              `json:"cursor_version"`
	CWD            string              `json:"cwd"`
	WorkspaceRoots []string            `json:"workspace_roots"`
	Attachments    []map[string]string `json:"attachments"`
	UserEmail      string              `json:"user_email"`
	TranscriptPath string              `json:"transcript_path"`
	HookEventName  string              `json:"hook_event_name"`
	Prompt         string              `json:"prompt,omitempty"`
	FilePath       string              `json:"file_path,omitempty"`
	Content        string              `json:"content,omitempty"`
	ToolName       string              `json:"tool_name,omitempty"`
	ToolInput      *smokeToolInput     `json:"tool_input,omitempty"`
}

type smokeToolInput struct {
	FilePath  string `json:"file_path"`
	Content   string `json:"content"`
	OldString string `json:"old_string"`
	NewString string `json:"new_string"`
}

// Main runs the spawn smoke test and returns the process exit status.
//
// It returns 2 when setup fails and 0 after it prints the JSON report.
//
// Example fields from the report:
//
//	{"payload_bytes": 512, "baseline": {"ok": true, "exit_code": 0}}
func Main() int {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	return run(logger)
}

func run(logger *slog.Logger) int {
	cfg, err := parseFlags()
	if err != nil {
		logger.Error("invalid spawn smoke flags", slog.Any("err", err))

		return exitUsage
	}

	inputFilePath, inputMode, inputBytes, cleanup, err := loadInput(cfg, logger)
	if err != nil {
		logger.Error("load spawn smoke input failed", slog.Any("err", err))

		return exitUsage
	}
	defer cleanup()

	targetBinary, err := resolveTargetBinary(cfg.targetBinary, logger)
	if err != nil {
		logger.Error("resolve spawn smoke target failed", slog.Any("err", err))

		return exitUsage
	}

	stopDaemon, err := startIsolatedDaemon(targetBinary, logger)
	if err != nil {
		logger.Error("start isolated smoke daemon failed", slog.Any("err", err))

		return exitUsage
	}
	defer stopDaemon()

	payloadBytes, err := buildPayload(cfg.payloadKind, string(inputBytes), logger)
	if err != nil {
		logger.Error("build spawn smoke payload failed", slog.Any("err", err))

		return exitUsage
	}

	out := report{
		TargetBinary: targetBinary,
		InputFile:    inputFilePath,
		InputMode:    inputMode,
		InputBytes:   len(inputBytes),
		PayloadKind:  cfg.payloadKind,
		PayloadBytes: len(payloadBytes),
		Baseline: runScenario(
			targetBinary,
			payloadBytes,
			padScenario{
				argvPadBytes: cfg.argvPadBytes,
				envPadBytes:  cfg.envPadBytes,
			},
		),
		Probes: nil,
	}

	out.Probes = runProbes(cfg, targetBinary, payloadBytes)

	logger.Info(
		"spawn smoke run completed",
		slog.String("target_binary", out.TargetBinary),
		slog.String("input_mode", out.InputMode),
		slog.Int("input_bytes", out.InputBytes),
		slog.String("payload_kind", out.PayloadKind),
		slog.Int("payload_bytes", out.PayloadBytes),
		slog.Bool("baseline_ok", out.Baseline.OK),
		slog.Int("probe_count", len(out.Probes)),
	)

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(out); err != nil {
		logger.Error("encode spawn smoke report failed", slog.Any("err", err))

		return exitUsage
	}

	return 0
}

// runProbes runs the enabled padding probes and returns their reports.
func runProbes(cfg config, targetBinary string, payloadBytes []byte) []probeReport {
	var probes []probeReport
	if cfg.probeEnv {
		probes = append(
			probes,
			probeLimit(
				"env_only",
				targetBinary,
				payloadBytes,
				cfg.probeStep,
				cfg.probeUpperBound,
				func(size int) padScenario {
					return padScenario{argvPadBytes: cfg.argvPadBytes, envPadBytes: size}
				},
			),
		)
	}

	if cfg.probeArgv {
		probes = append(
			probes,
			probeLimit(
				"argv_only",
				targetBinary,
				payloadBytes,
				cfg.probeStep,
				cfg.probeUpperBound,
				func(size int) padScenario {
					return padScenario{argvPadBytes: size, envPadBytes: cfg.envPadBytes}
				},
			),
		)
	}

	if cfg.probeCombined {
		probes = append(
			probes,
			probeLimit(
				"argv_plus_env_equal_split",
				targetBinary,
				payloadBytes,
				cfg.probeStep,
				cfg.probeUpperBound,
				func(size int) padScenario {
					argvPadBytes := size / combinedSplitParts

					return padScenario{argvPadBytes: argvPadBytes, envPadBytes: size - argvPadBytes}
				},
			),
		)
	}

	return probes
}

func parseFlags() (config, error) {
	cfg := config{
		targetBinary:    "",
		inputFile:       "",
		generateBytes:   0,
		payloadKind:     "",
		argvPadBytes:    0,
		envPadBytes:     0,
		probeEnv:        false,
		probeArgv:       false,
		probeCombined:   false,
		probeUpperBound: 0,
		probeStep:       0,
	}

	defaultTarget := filepath.Join(os.Getenv("HOME"), ".local", "bin", "agent-gate")

	flag.StringVar(
		&cfg.targetBinary,
		"target",
		defaultTarget,
		"path to the agent-gate binary to execute",
	)
	flag.StringVar(
		&cfg.inputFile,
		"input-file",
		"",
		"path to a large text file used to build the hook payload",
	)
	flag.IntVar(
		&cfg.generateBytes,
		"generate-bytes",
		defaultGenerateBytes,
		"generate lorem-style input of this size in a temporary directory instead of reading -input-file",
	)
	flag.StringVar(
		&cfg.payloadKind,
		"payload-kind",
		defaultPayloadKind,
		"payload shape: beforeSubmitPrompt, beforeReadFile, or preToolUse",
	)
	flag.IntVar(&cfg.argvPadBytes, "argv-pad-bytes", 0, "fixed argv padding to add to every spawn")
	flag.IntVar(&cfg.envPadBytes, "env-pad-bytes", 0, "fixed env padding to add to every spawn")
	flag.BoolVar(
		&cfg.probeEnv,
		"probe-env",
		true,
		"binary-search the env padding failure threshold",
	)
	flag.BoolVar(
		&cfg.probeArgv,
		"probe-argv",
		true,
		"binary-search the argv padding failure threshold",
	)
	flag.BoolVar(
		&cfg.probeCombined,
		"probe-combined",
		true,
		"binary-search the combined argv+env failure threshold",
	)
	flag.IntVar(
		&cfg.probeUpperBound,
		"probe-upper-bound",
		defaultProbeUpperBound,
		"maximum synthetic padding to test in bytes",
	)
	flag.IntVar(&cfg.probeStep, "probe-step", defaultProbeStep, "search granularity in bytes")
	flag.Parse()

	if cfg.inputFile == "" && cfg.generateBytes <= 0 {
		return config{}, errMissingInput
	}

	if cfg.inputFile != "" && cfg.generateBytes > 0 {
		return config{}, errConflictingInput
	}

	if cfg.generateBytes < 0 {
		return config{}, errNegativeGenerate
	}

	if cfg.probeUpperBound <= 0 {
		return config{}, errNonPositiveUpper
	}

	if cfg.probeStep <= 0 {
		return config{}, errNonPositiveStep
	}

	return cfg, nil
}

func loadInput(cfg config, logger *slog.Logger) (string, string, []byte, func(), error) {
	if cfg.inputFile != "" {
		inputBytes, err := os.ReadFile(cfg.inputFile)
		if err != nil {
			logger.Error(
				"read spawn smoke input file failed",
				slog.String("input_file", cfg.inputFile),
				slog.Any("err", err),
			)

			return "", "", nil, func() {}, fmt.Errorf("read input file: %w", err)
		}

		return cfg.inputFile, "file", inputBytes, func() {}, nil
	}

	tempDir, err := os.MkdirTemp("", "agent-gate-spawn-smoke-")
	if err != nil {
		logger.Error("create spawn smoke temp dir failed", slog.Any("err", err))

		return "", "", nil, func() {}, fmt.Errorf("create temp dir: %w", err)
	}

	inputPath := filepath.Join(tempDir, "lorem.txt")
	inputBytes := []byte(generateLoremText(cfg.generateBytes))
	if err := os.WriteFile(inputPath, inputBytes, 0o600); err != nil {
		_ = os.RemoveAll(tempDir)
		logger.Error(
			"write generated spawn smoke input failed",
			slog.String("input_file", inputPath),
			slog.Int("generate_bytes", cfg.generateBytes),
			slog.Any("err", err),
		)

		return "", "", nil, func() {}, fmt.Errorf("write generated input file: %w", err)
	}

	cleanup := func() {
		_ = os.RemoveAll(tempDir)
	}

	return inputPath, "generated", inputBytes, cleanup, nil
}

func resolveTargetBinary(target string, logger *slog.Logger) (string, error) {
	if target == "" {
		return "", errEmptyTarget
	}

	info, err := os.Stat(target)
	if err != nil {
		logger.Error(
			"stat spawn smoke target binary failed",
			slog.String("target_binary", target),
			slog.Any("err", err),
		)

		return "", fmt.Errorf("stat target binary %q: %w", target, err)
	}

	if info.IsDir() {
		return "", fmt.Errorf("target binary %q %w", target, errTargetIsDirectory)
	}

	return target, nil
}

// isolatedXDG maps a throwaway home to the XDG vars that route agent-gate's
// config, audit DB, and daemon socket. Setting these keeps replayed smoke
// payloads off the production daemon and out of the production audit DB.
func isolatedXDG(home string) map[string]string {
	return map[string]string{
		"XDG_CONFIG_HOME": filepath.Join(home, "config"),
		"XDG_STATE_HOME":  filepath.Join(home, "state"),
		// RuntimeDir appends "agent-gate", so the socket is
		// <home>/agent-gate/daemon.sock. Keeping home short matters because
		// macOS caps AF_UNIX paths near 104 bytes.
		"XDG_RUNTIME_DIR": home,
	}
}

// startIsolatedDaemon points agent-gate at a throwaway XDG home and starts a
// private daemon there, so smoke replays never reach the production daemon or
// its audit database. The returned cleanup stops the daemon and removes the
// home.
func startIsolatedDaemon(targetBinary string, logger *slog.Logger) (func(), error) {
	// Root under /tmp so the resulting unix socket path stays well under the
	// ~104-byte AF_UNIX limit macOS enforces.
	home, err := os.MkdirTemp("/tmp", "agsmk")
	if err != nil {
		logger.Error("create isolated smoke home failed", slog.Any("err", err))

		return nil, fmt.Errorf("create isolated smoke home: %w", err)
	}

	for key, value := range isolatedXDG(home) {
		if setErr := os.Setenv(key, value); setErr != nil {
			_ = os.RemoveAll(home)
			logger.Error(
				"set isolated XDG var failed",
				slog.String("key", key),
				slog.Any("err", setErr),
			)

			return nil, fmt.Errorf("set %s: %w", key, setErr)
		}
	}

	// Drop provider env so it cannot steer detection or audit on the isolated
	// daemon's replays.
	for _, key := range []string{"CODEX_CI", "CODEX_THREAD_ID"} {
		_ = os.Unsetenv(key)
	}

	if mkErr := agconfig.EnsureRuntimeDir(); mkErr != nil {
		_ = os.RemoveAll(home)
		logger.Error("create isolated runtime dir failed", slog.Any("err", mkErr))

		return nil, fmt.Errorf("create isolated runtime dir: %w", mkErr)
	}

	daemonCmd := exec.CommandContext(context.Background(), targetBinary, "daemon")
	daemonCmd.Env = os.Environ()
	if startErr := daemonCmd.Start(); startErr != nil {
		_ = os.RemoveAll(home)
		logger.Error("start isolated daemon failed", slog.Any("err", startErr))

		return nil, fmt.Errorf("start isolated daemon: %w", startErr)
	}

	cleanup := func() {
		if daemonCmd.Process != nil {
			_ = daemonCmd.Process.Kill()
			_, _ = daemonCmd.Process.Wait()
		}

		_ = os.RemoveAll(home)
	}

	socket := agconfig.DaemonSocketPath()
	if waitErr := waitForSocket(context.Background(), socket, socketWaitTimeout); waitErr != nil {
		cleanup()
		logger.Error(
			"isolated daemon not ready",
			slog.String("socket", socket),
			slog.Any("err", waitErr),
		)

		return nil, fmt.Errorf("isolated daemon not ready at %s: %w", socket, waitErr)
	}

	logger.Info(
		"isolated smoke daemon ready",
		slog.String("socket", socket),
		slog.String("home", home),
	)

	return cleanup, nil
}

// waitForSocket polls until the unix socket accepts a connection or the timeout
// elapses.
func waitForSocket(ctx context.Context, path string, timeout time.Duration) error {
	var dialer net.Dialer
	dialer.Timeout = socketDialTimeout

	deadline := spawnSmokeNow().Add(timeout)
	for spawnSmokeNow().Before(deadline) {
		conn, err := dialer.DialContext(ctx, "unix", path)
		if err == nil {
			_ = conn.Close()

			return nil
		}

		timer := time.NewTimer(socketPollInterval)
		<-timer.C
	}

	return socketTimeoutError{path: path}
}

func buildPayload(payloadKindValue string, largeText string, logger *slog.Logger) ([]byte, error) {
	payload := smokePayload{
		ConversationID: "spawn-smoke-conversation",
		GenerationID:   "spawn-smoke-generation",
		SessionID:      "spawn-smoke-conversation",
		Model:          "gpt-5.4",
		CursorVersion:  "3.2.11",
		CWD:            "/Users/agoodkind/Sites/agent-gate",
		WorkspaceRoots: []string{"/Users/agoodkind/Sites/agent-gate"},
		Attachments:    []map[string]string{},
		UserEmail:      "redacted@example.com",
		TranscriptPath: filepath.Join(os.TempDir(), "spawn-smoke.jsonl"),
		HookEventName:  "",
		Prompt:         "",
		FilePath:       "",
		Content:        "",
		ToolName:       "",
		ToolInput:      nil,
	}

	switch payloadKind(payloadKindValue) {
	case payloadKindBeforeSubmitPrompt:
		payload.HookEventName = string(payloadKindBeforeSubmitPrompt)
		payload.Prompt = largeText
	case payloadKindBeforeReadFile:
		payload.HookEventName = string(payloadKindBeforeReadFile)
		payload.FilePath = "/tmp/spawn-smoke.txt"
		payload.Content = largeText
	case payloadKindPreToolUse:
		payload.HookEventName = string(payloadKindPreToolUse)
		payload.ToolName = "edit_file"
		payload.ToolInput = &smokeToolInput{
			FilePath:  "/tmp/spawn-smoke.txt",
			Content:   largeText,
			OldString: "",
			NewString: largeText,
		}
	default:
		return nil, fmt.Errorf("%w %q", errUnsupportedPayload, payloadKindValue)
	}

	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		logger.Error(
			"marshal spawn smoke payload failed",
			slog.String("payload_kind", payloadKindValue),
			slog.Any("err", err),
		)

		return nil, fmt.Errorf("marshal %s payload: %w", payloadKindValue, err)
	}

	return payloadBytes, nil
}

func probeLimit(
	name string,
	targetBinary string,
	payloadBytes []byte,
	step int,
	upperBound int,
	buildScenario func(size int) padScenario,
) probeReport {
	low := 0
	lastOK := runScenario(targetBinary, payloadBytes, buildScenario(low))

	if !lastOK.OK {
		return probeReport{
			Name:      name,
			LowOK:     -1,
			HighFail:  0,
			LastOK:    lastOK,
			FirstFail: lastOK,
		}
	}

	high := step

	firstFail := runScenario(targetBinary, payloadBytes, buildScenario(high))
	for firstFail.OK && high < upperBound {
		low = high
		lastOK = firstFail
		high *= 2
		if high > upperBound {
			high = upperBound
		}

		firstFail = runScenario(targetBinary, payloadBytes, buildScenario(high))
		if high == upperBound {
			break
		}
	}

	if firstFail.OK {
		return probeReport{
			Name:     name,
			LowOK:    high,
			HighFail: -1,
			LastOK:   firstFail,
			FirstFail: runResult{
				OK:              false,
				ArgvPadBytes:    0,
				EnvPadBytes:     0,
				ElapsedMS:       0,
				StdoutBytes:     0,
				StderrBytes:     0,
				ExitCode:        0,
				ErrorKind:       "not_found",
				ErrorMessage:    "no failing threshold found within probe upper bound",
				ResponseSnippet: "",
			},
		}
	}

	for high-low > step {
		mid := roundUpToStep((low+high)/midpointDivisor, step)
		if mid >= high {
			mid = high - step
		}

		if mid <= low {
			mid = low + step
		}

		candidate := runScenario(targetBinary, payloadBytes, buildScenario(mid))
		if candidate.OK {
			low = mid
			lastOK = candidate

			continue
		}

		high = mid
		firstFail = candidate
	}

	return probeReport{
		Name:      name,
		LowOK:     low,
		HighFail:  high,
		LastOK:    lastOK,
		FirstFail: firstFail,
	}
}

func runScenario(targetBinary string, payloadBytes []byte, scenario padScenario) runResult {
	started := scenarioStartTime()

	args := []string{}
	if scenario.argvPadBytes > 0 {
		args = append(args, "--spawn-smoke-pad="+strings.Repeat("a", scenario.argvPadBytes))
	}

	cmd := exec.CommandContext(context.Background(), targetBinary, args...)
	cmd.Stdin = bytes.NewReader(payloadBytes)
	cmd.Env = append(
		os.Environ(),
		"AGENT_GATE_SPAWN_SMOKE_PAD="+strings.Repeat("e", scenario.envPadBytes),
	)

	stdout, err := cmd.Output()

	result := runResult{
		OK:              err == nil,
		ArgvPadBytes:    scenario.argvPadBytes,
		EnvPadBytes:     scenario.envPadBytes,
		ElapsedMS:       spawnSmokeNow().Sub(started).Milliseconds(),
		StdoutBytes:     len(stdout),
		StderrBytes:     0,
		ExitCode:        0,
		ErrorKind:       "",
		ErrorMessage:    "",
		ResponseSnippet: "",
	}

	if err == nil {
		result.ExitCode = 0
		result.ResponseSnippet = trimSnippet(stdout)

		return result
	}

	if exitErr, isExitErr := errors.AsType[*exec.ExitError](err); isExitErr {
		result.ExitCode = exitErr.ExitCode()
		result.StderrBytes = len(exitErr.Stderr)
		result.ErrorKind = "exit_error"
		result.ErrorMessage = exitErr.Error()
		result.ResponseSnippet = trimSnippet(stdout)

		return result
	}

	result.ExitCode = -1
	result.ErrorMessage = err.Error()

	if isE2BIG(err) {
		result.ErrorKind = "e2big"

		return result
	}

	result.ErrorKind = "start_error"

	return result
}

func scenarioStartTime() time.Time {
	return spawnSmokeNow()
}

func isE2BIG(err error) bool {
	if errors.Is(err, syscall.E2BIG) {
		return true
	}

	return strings.Contains(strings.ToLower(err.Error()), "argument list too long")
}

func roundUpToStep(value int, step int) int {
	remainder := value % step
	if remainder == 0 {
		return value
	}

	return value + step - remainder
}

func trimSnippet(data []byte) string {
	const limit = 160

	if len(data) <= limit {
		return string(data)
	}

	return string(data[:limit]) + "..."
}

func generateLoremText(targetBytes int) string {
	if targetBytes <= 0 {
		return ""
	}

	var builder strings.Builder
	builder.Grow(targetBytes + len(loremParagraph))

	for builder.Len() < targetBytes {
		builder.WriteString(loremParagraph)
	}

	text := builder.String()
	if len(text) <= targetBytes {
		return text
	}

	return text[:targetBytes]
}
