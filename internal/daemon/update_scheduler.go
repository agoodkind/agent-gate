package daemon

import (
	"context"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/launcher"
	"goodkind.io/agent-gate/internal/updateopts"
	"goodkind.io/go-makefile/selfupdate"
)

// StartUpdateScheduler runs the daemon-owned update loop.
func (s *Server) StartUpdateScheduler(ctx context.Context, stopDaemon func()) {
	if stopDaemon == nil {
		return
	}

	schedulerCtx, cancel := context.WithCancel(ctx)
	s.cfgMu.Lock()
	if s.updateCancel != nil {
		s.updateCancel()
	}

	s.updateCancel = cancel
	s.stopDaemon = stopDaemon
	s.cfgMu.Unlock()
	go func() {
		defer func() {
			if r := recover(); r != nil {
				s.log.ErrorContext(schedulerCtx, "update scheduler panic", "err", r)
			}
		}()
		s.installHookClient(schedulerCtx)
		s.runUpdateScheduler(schedulerCtx, stopDaemon)
	}()
}

// installHookClient installs the client of this release. Hooks use the full
// program when this install fails.
func (s *Server) installHookClient(ctx context.Context) {
	cfg := s.updateConfig()
	if cfg == nil || !cfg.UpdateEnabled() || cfg.UpdateMode() != config.UpdateModeApply {
		return
	}

	options := updateopts.Options(
		cfg,
		updateopts.Overrides{Client: nil, InstallPath: "", DryRun: false, Log: s.log},
	)
	if err := launcher.InstallRelease(ctx, options, config.DefaultHookClientPath()); err != nil {
		s.log.WarnContext(ctx, "hook client was not installed", "err", err)
	}
}

func (s *Server) runUpdateScheduler(ctx context.Context, stopDaemon func()) {
	selfupdate.RunScheduler(
		ctx,
		selfupdate.SchedulerHooks{
			Enabled: func() bool {
				cfg := s.updateConfig()
				return cfg != nil && cfg.UpdateEnabled()
			},
			Mode: func() string {
				cfg := s.updateConfig()
				if cfg == nil {
					return ""
				}

				return cfg.UpdateMode()
			},
			Options: func() selfupdate.Options {
				return updateopts.Options(
					s.updateConfig(),
					updateopts.Overrides{
						Client:      nil,
						InstallPath: "",
						DryRun:      false,
						Log:         nil,
					},
				)
			},
			StopForRelaunch: stopDaemon,
			Log:             s.log,
		},
	)
}

func (s *Server) updateConfig() *config.Config {
	snapshot := s.runtime.Load()
	if snapshot == nil {
		return nil
	}

	return snapshot.cfg
}
