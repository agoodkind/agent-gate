package deployment

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/processlock"
)

var (
	serviceName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	serviceTarget = regexp.MustCompile(`^gui/[0-9]+/[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

type platform string

const (
	launchdMissingService    = 113
	installReadinessInterval = 100 * time.Millisecond
	installReadinessTimeout  = 10 * time.Second
)

var (
	errDeploySettings    = errors.New("run make deploy with the user service settings")
	errDeployPlatform    = errors.New("deployment requires macOS or Linux")
	errDeployStopTimeout = errors.New(
		"the service did not release the daemon lock before the deployment deadline",
	)
)

func stopDeploymentService() error {
	return changeDeploymentService(false)
}

func startDeploymentService() error {
	return changeDeploymentService(true)
}

func changeDeploymentService(start bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), installReadinessTimeout)
	defer cancel()

	command, target, err := deploymentCommand(ctx, start)
	if err != nil {
		return err
	}

	output, err := command.CombinedOutput()
	if err != nil {
		if target == "" || start {
			return deploymentControlError(
				command.String()+": "+strings.TrimSpace(string(output)),
				err,
			)
		}

		// Rollback may start before launchd registers the new service.
		absent, probeErr := launchdUnloaded(ctx, target)
		if probeErr != nil || !absent {
			return deploymentControlError(command.String(), errors.Join(err, probeErr))
		}
	}

	if start {
		return nil
	}

	return waitDeploymentStop(ctx, target)
}

func deploymentCommand(ctx context.Context, start bool) (*exec.Cmd, string, error) {
	slog.DebugContext(ctx, "prepare service command", "start", start)
	switch platform(runtime.GOOS) {
	case "darwin":
		domain := "gui/" + strconv.Itoa(os.Getuid())
		label := serviceName.FindString(os.Getenv("LAUNCHD_LABEL"))
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, "", deploymentControlError("resolve launch agent directory", err)
		}

		plist, err := launchAgentPath(home, label)
		if err != nil {
			return nil, "", err
		}

		if domain != os.Getenv("LAUNCHD_DOMAIN") || plist != os.Getenv("LAUNCHD_PLIST") {
			return nil, "", errDeploySettings
		}

		target := serviceTarget.FindString(domain + "/" + label)
		if target == "" {
			return nil, "", errDeploySettings
		}

		if start {
			return exec.CommandContext(ctx, "launchctl", "bootstrap", domain, plist), target, nil
		}

		return exec.CommandContext(ctx, "launchctl", "bootout", domain, plist), target, nil
	case "linux":
		const unit = "agent-gate.service"
		if os.Getenv("SYSTEMD_UNIT") != unit {
			return nil, "", errDeploySettings
		}

		action := "stop"
		if start {
			action = "start"
		}

		return exec.CommandContext(ctx, "systemctl", "--user", action, unit), "", nil
	default:
		return nil, "", errDeployPlatform
	}
}

func launchAgentPath(home, label string) (string, error) {
	directory := filepath.Join(home, "Library", "LaunchAgents")
	entries, err := os.ReadDir(directory)
	if err != nil {
		return "", deploymentControlError("read launch agents", err)
	}

	for _, entry := range entries {
		if entry.Name() == label+".plist" && label != "" && !entry.IsDir() {
			return filepath.Join(directory, entry.Name()), nil
		}
	}

	return "", errDeploySettings
}

func waitDeploymentStop(ctx context.Context, target string) error {
	ticker := time.NewTicker(installReadinessInterval)
	defer ticker.Stop()

	for {
		unloaded := true
		if target != "" {
			var err error
			unloaded, err = launchdUnloaded(ctx, target)
			if err != nil {
				return err
			}
		}

		if unloaded {
			lock, err := processlock.Acquire(config.RuntimeDir())
			if err == nil {
				if releaseErr := lock.Release(); releaseErr != nil {
					return deploymentControlError("release daemon lock", releaseErr)
				}

				return nil
			}

			if !errors.Is(err, processlock.ErrBusy) {
				return deploymentControlError("check daemon lock", err)
			}
		}

		select {
		case <-ctx.Done():
			return errDeployStopTimeout
		case <-ticker.C:
		}
	}
}

func launchdUnloaded(ctx context.Context, target string) (bool, error) {
	slog.DebugContext(ctx, "check service state", "target", target)
	output, err := exec.CommandContext(ctx, "launchctl", "print", target).CombinedOutput()
	if err == nil {
		return false, nil
	}

	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == launchdMissingService &&
		strings.Contains(string(output), "Could not find service") {
		return true, nil
	}

	return false, deploymentControlError("check launchd service", err)
}

func deploymentControlError(action string, err error) error {
	slog.Warn(action, "err", err)

	return fmt.Errorf("%s: %w", action, err)
}
