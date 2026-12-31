// Copyright (c) 2024 Tigera, Inc. All rights reserved.

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/snowzach/rotatefilehook"
	cli "github.com/urfave/cli/v3"

	"github.com/projectcalico/calico/release/internal/command"
	"github.com/projectcalico/calico/release/internal/manifests"
	"github.com/projectcalico/calico/release/internal/operator"
	"github.com/projectcalico/calico/release/internal/outputs"
	"github.com/projectcalico/calico/release/internal/pinnedversion"
	"github.com/projectcalico/calico/release/internal/registry"
	"github.com/projectcalico/calico/release/internal/slack"
	"github.com/projectcalico/calico/release/internal/version"
)

const releaseDirName = "release"

var (
	// debug controls whether or not to emit debug level logging.
	debug bool

	// releaseOutputPath is the directory where all outputs are stored
	// relative to the repo root
	releaseOutputPath = []string{releaseDirName, "_output"}

	commandRunner          command.CommandRunner = command.RealRunner
	registryDigestResolver                       = registry.ResolveDigest
)

func logPrettifier(f *runtime.Frame) (string, string) {
	filename := path.Base(f.File)
	funcSegments := strings.Split(f.Function, "/")
	return fmt.Sprintf("%s()", funcSegments[len(funcSegments)-1]), fmt.Sprintf("%s:%d", filename, f.Line)
}

// configureLogging sets up logging to both stdout and a file.
func configureLogging(filename string) {
	if debug {
		logrus.SetLevel(logrus.DebugLevel)
	}

	logrus.SetFormatter(&multilineErrorFormatter{&logrus.TextFormatter{
		DisableLevelTruncation: true,
		CallerPrettyfier:       logPrettifier,
	}})

	rotateFileHook, err := rotatefilehook.NewRotateFileHook(rotatefilehook.RotateFileConfig{
		Filename:   filename,
		MaxSize:    100,
		MaxAge:     30,
		MaxBackups: 10,
		Level:      logrus.DebugLevel,
		Formatter: &multilineErrorFormatter{&logrus.TextFormatter{
			DisableColors:          true,
			DisableLevelTruncation: true,
			CallerPrettyfier:       logPrettifier,
		}},
	})
	if err != nil {
		panic(err)
	}

	logrus.AddHook(rotateFileHook)
}

// withLogging wraps a cli.ActionFunc with automatic log file configuration
// derived from the command's full name (e.g. "release prep" -> "release-prep.log").
func withLogging(action cli.ActionFunc) cli.ActionFunc {
	return func(ctx context.Context, c *cli.Command) error {
		cmdName := strings.TrimSpace(strings.TrimPrefix(c.FullName(), c.Root().Name))
		logFileName := strings.ReplaceAll(cmdName, " ", "-") + ".log"
		configureLogging(logFileName)
		return action(ctx, c)
	}
}

// SummaryAction is a command action that returns a version string,
// structured outputs, and an error. The version identifies the summary
// file path. Outputs are included in the summary YAML.
type SummaryAction func(context.Context, *cli.Command) (string, map[string]any, error)

// withSummary wraps a SummaryAction with timing, status, and summary file
// emission. The step name identifies the summary file (e.g. "release-prep").
// Summary write failures are logged but never mask the action error.
func withSummary(cfg *Config, step string, action SummaryAction) cli.ActionFunc {
	return func(ctx context.Context, c *cli.Command) error {
		started := time.Now()
		ver, outputsMap, actionErr := action(ctx, c)

		status := "success"
		if actionErr != nil {
			status = "failure"
		}
		if ver == "" {
			ver = "unknown"
		}
		summary := outputs.StepSummary{
			Status:    status,
			Started:   started,
			Completed: time.Now(),
			Outputs:   outputsMap,
		}
		outputDir := outputs.SummaryOutputDir(cfg.RepoRootDir)
		if err := outputs.WriteSummary(outputDir, ver, step, summary); err != nil {
			logrus.WithError(err).Warn("Failed to write summary file")
		}
		return actionErr
	}
}

// slackConfig returns a config for slack based on the CLI context.
func slackConfig(c *cli.Command) *slack.Config {
	return &slack.Config{
		Token:   c.String(slackTokenFlag.Name),
		Channel: c.String(slackChannelFlag.Name),
	}
}

type pinned func(cfg *Config, c *cli.Command) (*pinnedversion.Pin, error)

// oncePin memoizes a pin source so several callers in one command share it.
func oncePin(pin pinned) pinned {
	var (
		once sync.Once
		p    *pinnedversion.Pin
		err  error
	)
	return func(cfg *Config, c *cli.Command) (*pinnedversion.Pin, error) {
		once.Do(func() { p, err = pin(cfg, c) })
		return p, err
	}
}

var (
	generatePin = func(pc pinnedversion.Config, c *cli.Command) (*pinnedversion.Pin, error) {
		pin, err := pinnedversion.Load(pinLoader(pc, c))
		if err != nil {
			return nil, fmt.Errorf("load pin: %w", err)
		}
		return pin, nil
	}
	loadPin pinned = func(cfg *Config, c *cli.Command) (*pinnedversion.Pin, error) {
		return generatePin(pinConfig(cfg, c), c)
	}
	pinForBuild        = loadPin
	builtPin    pinned = func(cfg *Config, c *cli.Command) (*pinnedversion.Pin, error) {
		pin, err := pinnedversion.Load(pinnedversion.FileLoader{Dir: cfg.TmpDir, RootDir: cfg.RepoRootDir, Runner: commandRunner})
		// A planned build writes no pin, so a plan of build then publish has none to load.
		if errors.Is(err, fs.ErrNotExist) && c != nil && c.Bool(planFlag.Name) {
			logrus.WithError(err).Warn("No built pin, planning against the pin a build would write")
			return loadPin(cfg, c)
		}
		if err != nil {
			return nil, fmt.Errorf("load built pin: %w", err)
		}
		return pin, nil
	}
	pinForPublish = builtPin
)

func pinLoader(pc pinnedversion.Config, c *cli.Command) pinnedversion.Loader {
	l := localPinLoader(pc)
	if c.Bool(planFlag.Name) {
		return pinnedversion.PreviewLoader{LocalLoader: l}
	}
	return l
}

// A generated pin carries the git describe version, but a release publishes its
// images at the versions in the manifests.
func pinForRelease(cfg *Config, c *cli.Command) (*pinnedversion.Pin, error) {
	pc := pinConfig(cfg, c)
	// A release's operator is checked out at its version tag, and pinning a
	// repo moves its checkout to a branch.
	pc.Repos = nil
	pin, err := generatePin(pc, c)
	if err != nil {
		return nil, err
	}
	productVer, operatorVer, err := manifests.Versions(commandRunner, cfg.RepoRootDir)
	if err != nil {
		return nil, fmt.Errorf("versions from manifests: %w", err)
	}
	for name, component := range pin.Components {
		if component.Version == pin.ProductVersion {
			component.Version = productVer.String()
			pin.Components[name] = component
		}
	}
	pin.ProductVersion = productVer.String()
	pin.Operator.Version = operatorVer.String()
	return pin, nil
}

// releaseVersion is the version being released. A hashrelease is versioned from git.
var releaseVersion = func(cfg *Config, c *cli.Command) (*version.Version, error) {
	if c.Bool(hashreleaseFlag.Name) {
		v, err := command.Git(commandRunner).In(cfg.RepoRootDir).Version(true)
		if err != nil {
			return nil, fmt.Errorf("git version: %w", err)
		}
		ver, err := version.New(v)
		if err != nil {
			return nil, err
		}
		return &ver, nil
	}
	ver, _, err := manifests.Versions(commandRunner, cfg.RepoRootDir)
	if err != nil {
		return nil, fmt.Errorf("version from manifest: %w", err)
	}
	return &ver, nil
}

// outputDir is where a release's artifacts are gathered.
var outputDir = func(cfg *Config, c *cli.Command, version string) (string, error) {
	if c.Bool(hashreleaseFlag.Name) {
		pin := oncePin(pinForBuild)
		p, err := pin(cfg, c)
		if err != nil {
			return "", err
		}
		h, err := p.Hashrelease(baseHashreleaseOutputDir(cfg.RepoRootDir), false)
		if err != nil {
			return "", err
		}
		return h.Source, nil
	}
	return releaseOutputDir(cfg.RepoRootDir, version), nil
}

// recordsDir is keyed like outputDir, so a step run on its own records into the
// same release as the manager.
func recordsDir(cfg *Config, c *cli.Command, pin pinned, version string) (string, error) {
	if !c.Bool(hashreleaseFlag.Name) {
		return outputs.RecordsDir(cfg.OutputDir, version), nil
	}
	p, err := pin(cfg, c)
	if err != nil {
		return "", err
	}
	return outputs.RecordsDir(cfg.OutputDir, p.Hash), nil
}

// imagesToCheck skips components with their own registry, like flannel: each
// has its own check.
func imagesToCheck(imgs map[string]registry.Component, productVersion string, op operator.Operator) []string {
	var out []string
	add := func(c registry.Component) {
		if c.Version == productVersion {
			out = append(out, c.Image)
			return
		}
		out = append(out, c.Image+":"+c.Version)
	}
	for _, c := range imgs {
		if c.Registry == "" {
			add(c)
		}
	}
	for _, v := range operator.Variants() {
		if c := operator.Component(op, v); c.Image != op.Image {
			add(c)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

type postreleaseChecks struct {
	Action, RepoRoot                                              string
	ReleaseVersion, OperatorVersion, FlannelVersion, ChartVersion string
	HelmRelease                                                   string
	Org, Repo, Remote                                             string
	Images, Registries, HelmRegistries                            []string
	OperatorRegistry, OperatorImage                               string
	DownloadURL, ChartIndexURL                                    string
	SkipImages, SkipOperator, SkipCharts, SkipGitHubRelease       bool
}

// args runs only the checks' own package: a package under it would reject these flags.
func (p postreleaseChecks) args() ([]string, error) {
	if len(p.Images) == 0 {
		return nil, fmt.Errorf("no images to check")
	}
	if slices.Contains(p.Images, registry.OperatorImage) {
		return nil, fmt.Errorf("image list includes %s, which the checks take from -operator-registry and -operator-image", registry.OperatorImage)
	}
	args := []string{
		"--format=testname",
		"--", "-v", ".",
		"-action=" + p.Action,
		"-repo-root=" + p.RepoRoot,
		"-release-version=" + p.ReleaseVersion,
		"-operator-version=" + p.OperatorVersion,
		"-flannel-version=" + p.FlannelVersion,
		"-chart-version=" + p.ChartVersion,
		"-helm-release=" + p.HelmRelease,
		"-github-org=" + p.Org,
		"-github-repo=" + p.Repo,
		"-github-repo-remote=" + p.Remote,
		"-images=" + strings.Join(p.Images, ","),
		"-operator-registry=" + p.OperatorRegistry,
		"-operator-image=" + p.OperatorImage,
		"-download-url=" + p.DownloadURL,
		"-chart-index-url=" + p.ChartIndexURL,
		fmt.Sprintf("-skip-images=%t", p.SkipImages),
		fmt.Sprintf("-skip-operator=%t", p.SkipOperator),
		fmt.Sprintf("-skip-charts=%t", p.SkipCharts),
		fmt.Sprintf("-skip-github-release=%t", p.SkipGitHubRelease),
	}
	for _, r := range p.Registries {
		args = append(args, "-registry="+r)
	}
	for _, r := range p.HelmRegistries {
		args = append(args, "-helm-registry="+r)
	}
	return args, nil
}

func runPostreleaseChecks(cfg *Config, p postreleaseChecks) error {
	p.RepoRoot = cfg.RepoRootDir
	args, err := p.args()
	if err != nil {
		return fmt.Errorf("post-release checks: %w", err)
	}
	return runPostreleaseTests(cfg, args)
}

func runPostreleaseTests(cfg *Config, args []string) error {
	dir := filepath.Join(cfg.RepoRootDir, releaseDirName, "pkg", "postrelease")
	logTestCmdSecure(dir, "gotestsum", args)
	_, err := commandRunner.Run(filepath.Join(cfg.RepoRootDir, "bin", "gotestsum"), args, command.WithDir(dir), command.WithStream())
	return err
}

func logTestCmdSecure(dir, name string, args []string) {
	var sb strings.Builder
	replacementStr := "********"
	i := 0
	for i < len(args) {
		arg := args[i]
		sb.WriteString(" ")

		lowerArg := strings.ToLower(arg)
		if strings.Contains(lowerArg, "token") || strings.Contains(lowerArg, "password") {
			if strings.Contains(lowerArg, "=") {
				parts := strings.Split(arg, "=")
				sb.WriteString(parts[0])
				sb.WriteString("=")
				sb.WriteString(replacementStr)
			} else if i+1 < len(args) {
				sb.WriteString(arg)
				sb.WriteString(" ")
				sb.WriteString(replacementStr)
				i++
			}
		} else {
			sb.WriteString(arg)
		}
		i++
	}
	logrus.WithFields(logrus.Fields{
		"cmd": name + sb.String(),
		"dir": dir,
	}).Info("Running tests")
}
