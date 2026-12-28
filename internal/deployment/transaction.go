// Package deployment installs validated daemon and configuration pairs.
package deployment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/daemon"
	"goodkind.io/agent-gate/internal/deploylock"
	"goodkind.io/agent-gate/internal/hook"
	"goodkind.io/agent-gate/internal/launcher"
	"goodkind.io/agent-gate/internal/version"
)

var (
	errDeployMismatch = errors.New(
		"daemon identity or rule count differs from the validated installation",
	)
	errDeploymentChanged = errors.New("active files changed during deployment")
	errDeployToken       = errors.New("config replacement requires the recovery token")
)

type deploymentIdentity struct {
	hash  string
	rules int64
}

// Run updates an existing supervised installation.
//
// The staged executable validates configuration before acquiring the lock.
//
//   - A matching daemon releases waiting hooks.
//   - A failed health check triggers rollback.
func Run(args []string, stderr io.Writer, authorized bool) int {
	const argumentCount = 2
	const usageError = 2

	if len(args) != argumentCount {
		fmt.Fprintln(stderr, "usage: make deploy [DEPLOY_CONFIG=path]")

		return usageError
	}

	if err := deployPair(args[0], args[1], authorized); err != nil {
		fmt.Fprintf(stderr, "agent-gate deployment failed: %v\n", err)

		return 1
	}

	return 0
}

func deploymentError(action string, err error) error {
	slog.Error(action, "err", err)

	return fmt.Errorf("%s: %w", action, err)
}

func deployPair(target, candidate string, authorized bool) error {
	if candidate != "" && !authorized {
		return errDeployToken
	}

	if candidate == "" {
		candidate = config.Path()
	}

	plan, err := config.PrepareReplacement(candidate)
	if err != nil {
		return deploymentError("validate deployment configuration", err)
	}

	defer func() { _ = plan.Close() }()

	if failures := hook.ValidateConfig(plan.Config); len(failures) > 0 {
		return deploymentError("validate hooks", failures[0])
	}

	if err := daemon.ValidateRecordableRuleSet(plan.Config.Rules); err != nil {
		return deploymentError("validate audit rules", err)
	}

	if err := version.Initialize(); err != nil {
		return deploymentError("identify candidate", err)
	}

	source, err := os.Executable()
	if err != nil {
		return deploymentError("resolve candidate", err)
	}

	// The hook client stays in place when the installation has one.
	target = launcher.FullPath(target)

	files, err := stageDeployment(source, target)
	if err != nil {
		return err
	}
	defer files.cleanup()

	release, err := deploylock.Begin()
	if err != nil {
		return deploymentError("wait for hooks", err)
	}
	defer release()

	old, err := currentDeployment(target)
	if err != nil {
		return err
	}

	next := deploymentIdentity{hash: version.BuildHash(), rules: int64(len(plan.Config.Rules))}
	if old.rules != next.rules {
		return errDeployMismatch
	}

	if !files.unchanged() {
		return errDeploymentChanged
	}

	return files.activate(plan, old, next)
}

func currentDeployment(target string) (deploymentIdentity, error) {
	slog.Debug("validate rollback executable", "path", target)
	var empty deploymentIdentity

	current, err := deploymentStatus()
	if err != nil {
		return empty, err
	}

	data, err := os.ReadFile(target)
	if err != nil {
		return empty, deploymentError("read installed binary", err)
	}

	digest := sha256.Sum256(data)
	if current.hash != hex.EncodeToString(digest[:])[:12] {
		return empty, errDeployMismatch
	}

	ctx, cancel := context.WithTimeout(context.Background(), deploymentTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, target, "config", "check")
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return empty, deploymentError("validate rollback configuration", err)
	}

	return current, nil
}

const deploymentTimeout = installReadinessTimeout

func deploymentStatus() (deploymentIdentity, error) {
	var empty deploymentIdentity

	ctx, cancel := context.WithTimeout(context.Background(), deploymentTimeout)
	defer cancel()

	client, err := daemon.Connect(ctx)
	if err != nil {
		return empty, deploymentError("connect to daemon", err)
	}

	defer func() { _ = client.Close() }()

	status, err := client.StatusContext(ctx)
	if err != nil {
		return empty, deploymentError("read daemon status", err)
	}

	if status.GetConfigError() != "" {
		return empty, errDeployMismatch
	}

	return deploymentIdentity{hash: status.GetBuildHash(), rules: status.GetRulesLoaded()}, nil
}

func waitDeployment(expected deploymentIdentity) error {
	deadline := time.NewTimer(deploymentTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(installReadinessInterval)
	defer ticker.Stop()

	for {
		select {
		case <-deadline.C:
			return errDeployMismatch
		case <-ticker.C:
			if _, err := os.Stat(config.DaemonSocketPath()); err != nil {
				continue
			}

			got, err := deploymentStatus()
			if err != nil {
				continue
			}

			if got != expected {
				return errDeployMismatch
			}

			return nil
		}
	}
}

type deploymentFiles struct {
	stop                                     func() error
	start                                    func() error
	wait                                     func(deploymentIdentity) error
	target, active, staged, previous, backup string
	original                                 []byte
	keep                                     bool
}

func stageDeployment(source, target string) (*deploymentFiles, error) {
	slog.Debug("stage deployment", "target", target)
	active, err := filepath.EvalSymlinks(config.Path())
	if err != nil {
		return nil, deploymentError("resolve active configuration", err)
	}

	original, err := os.ReadFile(active)
	if err != nil {
		return nil, deploymentError("read active configuration", err)
	}

	binDir, err := os.MkdirTemp(filepath.Dir(target), ".agent-gate-deploy-")
	if err != nil {
		return nil, deploymentError("stage installation", err)
	}

	cfgDir, err := os.MkdirTemp(filepath.Dir(active), ".agent-gate-deploy-")
	if err != nil {
		_ = os.Remove(binDir)

		return nil, deploymentError("stage configuration", err)
	}

	files := &deploymentFiles{
		stop:     stopDeploymentService,
		start:    startDeploymentService,
		wait:     waitDeployment,
		target:   target,
		active:   active,
		staged:   filepath.Join(binDir, "new"),
		previous: filepath.Join(binDir, "old"),
		backup:   filepath.Join(cfgDir, "old"),
		original: original,
		keep:     false,
	}
	if err := files.prepare(source); err != nil {
		files.cleanup()

		return nil, err
	}

	return files, nil
}

func (files *deploymentFiles) prepare(source string) error {
	slog.Debug("prepare rollback files", "target", files.target)
	if err := os.Link(files.target, files.previous); err != nil {
		return deploymentError("preserve current executable", err)
	}

	if err := os.WriteFile(files.backup, files.original, 0o600); err != nil {
		return deploymentError("preserve configuration", err)
	}

	data, err := os.ReadFile(source)
	if err != nil {
		return deploymentError("read candidate binary", err)
	}

	directory, err := os.OpenRoot(filepath.Dir(files.staged))
	if err != nil {
		return deploymentError("open staging directory", err)
	}

	defer func() { _ = directory.Close() }()

	if err := directory.WriteFile("new", data, 0o700); err != nil {
		return deploymentError("copy candidate binary", err)
	}

	return nil
}

func (files *deploymentFiles) unchanged() bool {
	current, err := os.ReadFile(files.active)
	if err != nil || !bytes.Equal(current, files.original) {
		return false
	}

	old, err := os.Stat(files.previous)
	if err != nil {
		return false
	}

	installed, err := os.Stat(files.target)

	return err == nil && os.SameFile(old, installed)
}

func (files *deploymentFiles) cleanup() {
	for _, path := range []string{files.previous, files.backup} {
		directory := filepath.Dir(path)
		if files.keep {
			slog.Warn("rollback files retained", "directory", directory)

			continue
		}

		if err := os.RemoveAll(directory); err != nil {
			slog.Warn("remove deployment files", "err", err)
		}
	}
}

func (files *deploymentFiles) activate(
	plan *config.DefaultsPlan,
	old deploymentIdentity,
	next deploymentIdentity,
) error {
	slog.Info("activate deployment", "rules", next.rules, "build", next.hash)
	if err := os.Rename(files.staged, files.target); err != nil {
		return deploymentError("install executable", err)
	}

	if err := files.stop(); err != nil {
		slog.Warn("stop daemon failed", "err", err)
		restore := os.Rename(files.previous, files.target)
		if restore != nil {
			files.keep = true

			return errors.Join(err, restore)
		}

		if running, statusErr := deploymentStatus(); statusErr != nil || running != old {
			if restartErr := files.start(); restartErr != nil {
				return errors.Join(err, restartErr)
			}

			return errors.Join(err, files.wait(old))
		}

		return err
	}

	changed := !bytes.Equal(plan.Content, files.original)
	if changed {
		if _, err := config.ApplyDefaults(plan); err != nil {
			return files.rollback(old, false, err)
		}
	}

	if err := files.start(); err != nil {
		return files.rollback(old, changed, err)
	}

	if err := files.wait(next); err != nil {
		if stopErr := files.stop(); stopErr != nil {
			files.keep = true

			return errors.Join(err, stopErr)
		}

		return files.rollback(old, changed, err)
	}

	return nil
}

func (files *deploymentFiles) rollback(old deploymentIdentity, changed bool, cause error) error {
	slog.Warn("restore previous installation", "err", cause)
	files.keep = true
	if changed {
		if err := os.Rename(files.backup, files.active); err != nil {
			return errors.Join(cause, err)
		}
	}

	if err := os.Rename(files.previous, files.target); err != nil {
		return errors.Join(cause, err)
	}

	if err := files.start(); err != nil {
		return errors.Join(cause, err)
	}

	if err := files.wait(old); err != nil {
		return errors.Join(cause, err)
	}

	files.keep = false

	return deploymentError("restored previous binary and configuration", cause)
}
