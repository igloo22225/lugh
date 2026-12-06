// Copyright 2026 yubikey-agent contributors
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// piv-object-overlay stages the pinned piv-go dependency and adds the agent's
// PIV object methods. The optional beta build also patches in native PQ.
// This temporary workaround avoids maintaining a fork until upstream
// go-piv/piv-go supports arbitrary PIV data objects and native PQ.
package main

import (
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	pivModule  = "github.com/go-piv/piv-go/v2"
	pivVersion = "v2.5.0"
)

//go:embed object.go.txt
var objectSource []byte

//go:embed beta-piv.patch
var betaPatch string

func main() {
	if err := run(os.Args[1:]); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			os.Exit(exit.ExitCode())
		}
		fmt.Fprintln(os.Stderr, "piv-object-overlay:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("piv-object-overlay", flag.ContinueOnError)
	hardware := flags.Bool("hardware", false, "enable the beta PIV provider (requires Git)")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	args = flags.Args()
	if len(args) == 0 || (args[0] != "build" && args[0] != "test" && args[0] != "run") {
		return errors.New("usage: go run ./contrib/piv-object-overlay [-hardware] {build|test|run} [go arguments]")
	}
	for _, arg := range args[1:] {
		name, _, _ := strings.Cut(arg, "=")
		switch name {
		case "-mod", "-modfile", "-overlay", "-tags", "--mod", "--modfile", "--overlay", "--tags":
			return fmt.Errorf("%s is managed by the build wrapper", name)
		}
	}

	tmp, err := os.MkdirTemp("", "yka-piv-overlay-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, file := range []string{"go.mod", "go.sum"} {
		data, err := os.ReadFile(file)
		if err != nil {
			return fmt.Errorf("run from the repository root: %w", err)
		}
		if err := os.WriteFile(filepath.Join(tmp, file), data, 0600); err != nil {
			return err
		}
	}
	modFlag := "-modfile=" + filepath.Join(tmp, "go.mod")
	var selected struct {
		Version string
		Replace *struct{}
	}
	if err := goJSON(&selected, "list", modFlag, "-mod=readonly", "-m", "-json", pivModule); err != nil {
		return err
	}
	if selected.Version != pivVersion || selected.Replace != nil {
		return fmt.Errorf("this build wrapper requires unmodified %s@%s in go.mod", pivModule, pivVersion)
	}

	var downloaded struct{ Dir, Sum, GoModSum string }
	if err := goJSON(&downloaded, "mod", "download", modFlag, "-json", pivModule+"@"+pivVersion); err != nil {
		return err
	}
	// Go verifies downloaded modules against go.sum. Also require the sums
	// to have been pinned in the repository, not added to the temporary file.
	sums, err := os.ReadFile("go.sum")
	if err != nil {
		return err
	}
	for version, checksum := range map[string]string{pivVersion: downloaded.Sum, pivVersion + "/go.mod": downloaded.GoModSum} {
		if checksum == "" || !strings.Contains("\n"+string(sums), "\n"+pivModule+" "+version+" "+checksum+"\n") {
			return fmt.Errorf("go.sum does not pin %s@%s", pivModule, version)
		}
	}
	source := filepath.Join(tmp, "piv-go")
	if err := os.CopyFS(source, os.DirFS(downloaded.Dir)); err != nil {
		return fmt.Errorf("stage piv-go outside the module cache: %w", err)
	}
	if *hardware {
		cmd := exec.Command("git", "apply", "--whitespace=nowarn", "-")
		cmd.Dir, cmd.Stdin, cmd.Stderr = source, strings.NewReader(betaPatch), os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("applying beta piv-go patch: %w", err)
		}
	}
	file, err := os.OpenFile(filepath.Join(source, "piv", "agent_object_overlay.go"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = file.Write(objectSource)
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	if err := goCommand("mod", "edit", modFlag, "-replace="+pivModule+"="+source).Run(); err != nil {
		return err
	}
	command := []string{args[0], modFlag, "-mod=readonly"}
	if *hardware {
		command = append(command, "-tags=pivpqc")
	}
	cmd := goCommand(append(command, args[1:]...)...)
	cmd.Stdin, cmd.Stdout = os.Stdin, os.Stdout
	// Pass interrupts to go and wait for it, so the deferred cleanup runs.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		for s := range sig {
			cmd.Process.Signal(s)
		}
	}()
	return cmd.Wait()
}

func goCommand(args ...string) *exec.Cmd {
	cmd := exec.Command("go", args...)
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=")
	cmd.Stderr = os.Stderr
	return cmd
}

func goJSON(out any, args ...string) error {
	data, err := goCommand(args...).Output()
	if err != nil {
		return fmt.Errorf("go %s: %w\n%s", strings.Join(args, " "), err, data)
	}
	return json.Unmarshal(data, out)
}
