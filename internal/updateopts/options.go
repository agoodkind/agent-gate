// Package updateopts adapts agent-gate configuration to selfupdate options.
package updateopts

import (
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/launcher"
	"goodkind.io/agent-gate/internal/version"
	gkversion "goodkind.io/gklog/version"
	"goodkind.io/go-makefile/selfupdate"
)

// Overrides carries operation-specific update settings.
type Overrides struct {
	Client      *http.Client
	InstallPath string
	DryRun      bool
	Log         *slog.Logger
}

// Options builds selfupdate options while preserving agent-gate's on-disk paths.
func Options(cfg *config.Config, overrides Overrides) selfupdate.Options {
	allowPrerelease := true
	if cfg != nil {
		allowPrerelease = cfg.UpdateAllowPrerelease()
	}

	return selfupdate.Options{
		Config: selfupdate.Config{
			Repo:              updateRepo(cfg),
			Binary:            "agent-gate",
			DarwinImage:       "agent-gate",
			DarwinMember:      "agent-gate-full",
			CurrentVersion:    gkversion.Version,
			CurrentCommit:     gkversion.Commit,
			CurrentBuildHash:  version.BuildHash(),
			SignerWorkflowURI: "",
			APIBaseURL:        "",
			APIBaseURLEnv:     "",
			AuthToken:         "",
			WebBaseURL:        "",
			ValidateArgs:      nil,
			ValidateMatch:     "",
			ValidateEnv:       nil,
			MaxDownloadBytes:  0,
			MaxBinaryBytes:    0,
			// CurrentDirty is the updater's never-auto-replace flag. It carries
			// every locally built binary, not only one built from a dirty
			// worktree, because a clean local build is equally not a release
			// and equally must not be overwritten by one.
			CurrentDirty:    isLocalBuild(gkversion.Version, gkversion.Dirty == "true"),
			AllowPrerelease: &allowPrerelease,
			Interval:        updateInterval(cfg),
			WebBaseURLEnv:   "AGENT_GATE_UPDATE_WEB_BASE_URL",
		},
		Client:         overrides.Client,
		InstallPath:    installPath(overrides.InstallPath),
		CacheDir:       filepath.Join(config.DefaultCacheDir(), "update"),
		StatePath:      config.DefaultUpdateStatePath(),
		DryRun:         overrides.DryRun,
		Log:            overrides.Log,
		RequiredAssets: nil,
		ChecksumsAsset: "",
		ExpectedCommit: "",
	}
}

// installPath returns the file that an update replaces. The hook client stays in
// place when the installation has one.
//
// Example with the client:
//
//	/Users/person/.local/bin/agent-gate-full
func installPath(override string) string {
	if override != "" {
		return override
	}

	path, err := os.Executable()
	if err != nil {
		slog.Warn("resolve update path failed", "err", err)

		return ""
	}

	return launcher.FullPath(path)
}

func updateRepo(cfg *config.Config) string {
	if cfg == nil {
		return config.DefaultUpdateRepo
	}

	return cfg.UpdateRepo()
}

func updateInterval(cfg *config.Config) time.Duration {
	if cfg == nil {
		return 24 * time.Hour
	}

	return cfg.UpdateInterval()
}
