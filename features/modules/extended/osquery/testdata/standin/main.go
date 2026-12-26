// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Command standin takes the place of the osquery binary in the tests of the
// runner. The word after SELECT in the query picks what it does. With a file
// response.json in the folder of its bundle it prints that file instead.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const mib = 1 << 20

func main() {
	if len(os.Args) == 2 && os.Args[1] == "sleeper" {
		time.Sleep(time.Hour)
	}
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if response, err := os.ReadFile(responseFile()); err == nil {
		_, _ = os.Stdout.Write(response)
		return
	}
	words := strings.Fields(line)
	if len(words) < 2 {
		fatal("no query")
	}
	mode, ok := modes[words[1]]
	if !ok {
		fatal("unknown mode " + words[1])
	}
	mode(line)
}

var modes = map[string]func(line string){
	"report":     report,
	"memory":     func(string) { eatMemory(math.MaxInt); time.Sleep(time.Hour) },
	"memorystop": func(string) { eatMemory(264); time.Sleep(time.Hour) },
	"disk":       fillDisk,
	"loop":       func(string) { signal.Ignore(); reportQuery(); spin() },
	"sleep":      func(string) { reportQuery(); time.Sleep(time.Hour) },
	"rows3":      func(string) { fmt.Println(`[{"n":"1"},{"n":"2"},{"n":"3"}]`) },
	"endless":    endlessRows,
	"onebigrow":  func(string) { fmt.Printf(`[{"n":"%s"}]`, strings.Repeat("x", 8*mib)) },
	"empty":      func(string) { fmt.Println("[\n\n]") },
	"badjson":    func(string) { fmt.Println(`[{"n":"1"},oops]`) },
	"notstrings": func(string) { fmt.Println(`[{"n":{"m":1}}]`) },
	"cut":        func(string) { fmt.Println(`[{"n":"1"},`) },
	"silent":     func(string) {},
	"twoarrays":  func(string) { fmt.Println(`[{"n":"1"}][]`) },
	"fail":       fail,
	"nomemory":   func(string) { fatal("Error: out of memory") },
	"limits":     printLimits,
	"child":      func(string) { leaveChild(os.Stdout) },
	"quietchild": func(string) { leaveChild(nil) },
}

func responseFile() string {
	self, err := os.Executable()
	if err != nil {
		fatal(err.Error())
	}
	return filepath.Join(filepath.Dir(self), "..", "response.json")
}

func fatal(msg string) {
	fmt.Fprintln(os.Stderr, "standin:", msg)
	os.Exit(3)
}

// reportQuery tells the test that this process runs and has its query, with a file
// beside the run folders.
func reportQuery() {
	if err := os.WriteFile(filepath.Join("..", "query.received"), nil, 0o600); err != nil {
		fatal(err.Error())
	}
}

func printRows(rows ...map[string]string) {
	if err := json.NewEncoder(os.Stdout).Encode(rows); err != nil {
		fatal(err.Error())
	}
}

// report prints what the runner gave the process.
func report(line string) {
	cwd, err := os.Getwd()
	if err != nil {
		fatal(err.Error())
	}
	printRows(map[string]string{
		"args":  strings.Join(os.Args[1:], "\n"),
		"env":   strings.Join(os.Environ(), "\n"),
		"cwd":   cwd,
		"stdin": line,
	})
}

// printLimits prints the limits the Linux kernel holds for this process.
func printLimits(string) {
	limits, err := os.ReadFile("/proc/self/limits")
	if err != nil {
		fatal(err.Error())
	}
	printRows(map[string]string{"limits": string(limits)})
}

func spin() {
	for i := 0; ; i++ {
		if i < 0 {
			return
		}
	}
}

var kept [][]byte

// eatMemory takes blocks of 1 MiB and keeps them.
func eatMemory(blocks int) {
	for len(kept) < blocks {
		block := make([]byte, mib)
		for i := range block {
			block[i] = 1
		}
		kept = append(kept, block)
		if len(kept)%16 == 0 {
			time.Sleep(time.Millisecond)
		}
	}
}

// fillDisk writes many small files, so that no single one is over a limit.
func fillDisk(string) {
	block := make([]byte, mib)
	for i := 0; ; i++ {
		// #nosec G303 -- the runner points the temp folder at a private one
		if err := os.WriteFile(filepath.Join(os.TempDir(), strconv.Itoa(i)), block, 0o600); err != nil {
			fatal(err.Error())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func endlessRows(string) {
	out := bufio.NewWriter(os.Stdout)
	_, _ = out.WriteString(`[{"n":"x"}`)
	for {
		if _, err := out.WriteString(`,{"n":"` + strings.Repeat("x", 100) + `"}`); err != nil {
			return
		}
	}
}

// fail does what osquery does with a query it cannot run: an empty answer on
// stdout, a message on stderr and exit code 1.
func fail(string) {
	fmt.Println("[]")
	fmt.Fprintln(os.Stderr, "Error: near line 1: no such column: x\nFORGED level=info "+strings.Repeat("y", 100_000))
	os.Exit(1)
}

// leaveChild ends with a good answer and leaves a process behind that has the
// given stdout. The last thing it does is to write its own id and the id of that
// process as one line to a file beside the run folders.
func leaveChild(stdout *os.File) {
	cmd := exec.Command(os.Args[0], "sleeper") // #nosec G204 G702 -- this program itself
	if stdout != nil {
		cmd.Stdout = stdout
	}
	if err := cmd.Start(); err != nil {
		fatal(err.Error())
	}
	fmt.Println("[]")
	ids := fmt.Sprintf("%d %d\n", os.Getpid(), cmd.Process.Pid)
	// #nosec G703 -- fixed name
	if err := os.WriteFile(filepath.Join("..", "child.pid"), []byte(ids), 0o600); err != nil {
		fatal(err.Error())
	}
}
