package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// The app and CLI inspect and change the same user-level files. Installed
// means configured on disk. Only the agent knows whether a hook is trusted.
type hookStatus struct {
	Installed bool   `json:"installed"`
	Partial   bool   `json:"partial"`
	Path      string `json:"path"`
	Problem   string `json:"problem,omitempty"`
	starts    bool
}

func hookPaths(kind string) ([]string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	dir := func(key, fallback string) string {
		if d := os.Getenv(key); d != "" {
			return d
		}
		return filepath.Join(home, fallback)
	}
	switch kind {
	case "claude":
		return []string{filepath.Join(dir("CLAUDE_CONFIG_DIR", ".claude"), "settings.json")}, nil
	case "codex":
		return []string{filepath.Join(dir("CODEX_HOME", ".codex"), "hooks.json")}, nil
	case "skill":
		return []string{filepath.Join(dir("CLAUDE_CONFIG_DIR", ".claude"), "skills/prfect/SKILL.md")}, nil
	case "zsh":
		d := dir("ZDOTDIR", "")
		return []string{filepath.Join(d, ".zshrc"), filepath.Join(d, ".zprofile")}, nil
	case "bash":
		// Bash reads the first login file that exists. Never shadow .profile.
		login := filepath.Join(home, ".bash_profile")
		for _, name := range []string{".bash_profile", ".bash_login", ".profile"} {
			p := filepath.Join(home, name)
			if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
				login = p
				break
			}
		}
		return []string{filepath.Join(home, ".bashrc"), login}, nil
	}
	return nil, fmt.Errorf("unknown hook %q", kind)
}

func inspectHook(kind string) hookStatus {
	s, err := manageHook(kind, "", "", "")
	if err != nil {
		s.Problem = err.Error()
	}
	return s
}

func manageHook(kind, self, server, action string) (hookStatus, error) {
	var s hookStatus
	paths, err := hookPaths(kind)
	if err != nil {
		return s, err
	}
	s.Path = strings.Join(paths, ", ")
	var changes []hookFile
	for i, p := range paths {
		f, err := readHookFile(p)
		if err != nil {
			return s, err
		}
		switch kind {
		case "skill":
			if f.path != p {
				return s, errors.New("Manage this linked skill manually.")
			}
			s.Installed = string(f.before) == agentSkill
			if f.exists && !s.Installed {
				return s, errors.New("Custom skill found. Manage this file manually.")
			}
			f.after = []byte(agentSkill)
			if action == "remove" {
				f.remove = true
			}
		case "zsh", "bash":
			found := false
			var out strings.Builder
			for _, line := range strings.SplitAfter(string(f.before), "\n") {
				if ownedShellLine(strings.TrimSpace(line), kind) {
					found = true
					continue
				}
				out.WriteString(line)
			}
			if found {
				s.Installed = true
			}
			if kind == "zsh" && (i == 0 || found) {
				s.Path = p
			}
			if action == "install" && (i == 0 || kind == "bash") {
				if out.Len() > 0 && !strings.HasSuffix(out.String(), "\n") {
					out.WriteByte('\n')
				}
				out.WriteString(shellHookLine(self, kind) + "\n")
			}
			f.after = []byte(out.String())
		default:
			f.after, err = editAgentHooks(f.before, kind, self, server, action, &s)
			if err != nil {
				return s, fmt.Errorf("%s: %w", p, err)
			}
		}
		if action != "" && (f.remove && f.exists || !f.remove && !bytes.Equal(f.before, f.after)) {
			changes = append(changes, f)
		}
	}
	for _, f := range changes {
		if err := f.save(); err != nil {
			return s, err
		}
	}
	return s, nil
}

func shellHookLine(self, kind string) string {
	// .profile can also be sourced by shells other than bash.
	return fmt.Sprintf(`if [ -n "${%s_VERSION:-}" ] && [ -x %s ]; then eval "$(%s rex hook %s)"; fi # prfect`, strings.ToUpper(kind), shellQuote(self), shellQuote(self), kind)
}

// Match only the commands we generate, including the former Copy Line.
var hookBinary = regexp.MustCompile(`^'(/(?:[^']|'\\'')*/prfect|/prfect)'`)

func ownedShellLine(line, kind string) bool {
	if line == `eval "$(prfect rex hook `+kind+`)"` {
		return true
	}
	_, rest, _ := strings.Cut(line, " && [ -x ")
	m := hookBinary.FindStringSubmatch(rest)
	return m != nil && line == shellHookLine(strings.ReplaceAll(m[1], `'\''`, "'"), kind)
}

var serverSuffix = regexp.MustCompile(`^ --start --server '(?:[^']|'\\'')*'$`)

func ownedAgentCommand(cmd, kind, event string) bool {
	bin := hookBinary.FindString(cmd)
	if bin == "" {
		return false
	}
	tail := strings.TrimPrefix(cmd, bin)
	if event == "PreToolUse" {
		return kind == "claude" && tail == " rex hook claude --report"
	}
	suffix, ok := strings.CutPrefix(tail, " rex hook "+kind+" --session-start")
	return ok && (suffix == "" || kind == "claude" && serverSuffix.MatchString(suffix))
}

func agentSpec(kind, self, server string) map[string]any {
	cmd := shellQuote(self) + " rex hook codex --session-start"
	if kind == "claude" {
		cmd = claudeHookCommand(self, server)
	}
	spec := map[string]any{"SessionStart": []any{map[string]any{"hooks": []any{map[string]any{"type": "command", "command": cmd}}}}}
	if kind == "claude" {
		spec["PreToolUse"] = []any{map[string]any{"matcher": "Bash", "hooks": []any{map[string]any{"type": "command", "command": claudeReportCommand(self), "timeout": 2}}}}
	}
	return spec
}

func editAgentHooks(data []byte, kind, self, server, action string, s *hookStatus) ([]byte, error) {
	root := map[string]any{}
	if data != nil {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if dec.Decode(&root) != nil || root == nil || dec.Decode(new(any)) != io.EOF {
			return nil, errors.New("expected a JSON settings object")
		}
	}
	hooks, ok := root["hooks"].(map[string]any)
	if !ok {
		if _, exists := root["hooks"]; exists {
			return nil, errors.New("expected a hooks object")
		}
		hooks = map[string]any{}
	}
	spec := agentSpec(kind, self, server)
	found := 0
	for event, want := range spec {
		raw, exists := hooks[event]
		groups, ok := raw.([]any)
		if exists && !ok {
			return nil, fmt.Errorf("expected an array for %s", event)
		}
		seen := false
		kept := groups[:0]
		for _, g := range groups {
			group, _ := g.(map[string]any)
			entries, ok := group["hooks"].([]any)
			if !ok {
				return nil, fmt.Errorf("invalid %s hook group", event)
			}
			remaining := entries[:0]
			for _, entry := range entries {
				obj, _ := entry.(map[string]any)
				cmd, _ := obj["command"].(string)
				if obj["type"] == "command" && ownedAgentCommand(cmd, kind, event) {
					seen = true
					if strings.Contains(cmd, "--session-start --start") {
						s.starts = true
					}
					continue
				}
				remaining = append(remaining, entry)
			}
			if len(entries) > 0 && len(remaining) == 0 {
				continue
			}
			group["hooks"] = remaining
			kept = append(kept, g)
		}
		if seen {
			found++
		}
		if action == "install" {
			kept = append(kept, want.([]any)...)
		}
		if len(kept) > 0 {
			hooks[event] = kept
		} else if seen {
			delete(hooks, event)
		}
	}
	s.Installed = found == len(spec)
	s.Partial = found > 0 && !s.Installed
	if action == "" || action == "remove" && found == 0 {
		return data, nil
	}
	if len(hooks) == 0 {
		delete(root, "hooks")
	} else {
		root["hooks"] = hooks
	}
	b, err := json.MarshalIndent(root, "", "  ")
	return append(b, '\n'), err
}

// Resolve dotfile symlinks and replace the target atomically. Don't overwrite
// edits made between inspection and save.
type hookFile struct {
	remove        bool
	path          string
	exists        bool
	mode          os.FileMode
	before, after []byte
}

func readHookFile(path string) (hookFile, error) {
	f := hookFile{path: path, mode: 0600}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return f, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		f.path, err = filepath.EvalSymlinks(path)
		if err != nil {
			return f, err
		}
		info, err = os.Stat(f.path)
		if err != nil {
			return f, err
		}
	}
	if !info.Mode().IsRegular() {
		return f, fmt.Errorf("%s is not a regular file", path)
	}
	f.exists = true
	f.mode = info.Mode().Perm()
	f.before, err = os.ReadFile(f.path)
	return f, err
}
func (f hookFile) save() error {
	dir := filepath.Dir(f.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	current, err := readHookFile(f.path)
	if err != nil {
		return err
	}
	if current.exists != f.exists || current.path != f.path || !bytes.Equal(current.before, f.before) {
		return fmt.Errorf("%s changed during setup. Try again", f.path)
	}
	if f.remove {
		return os.Remove(f.path)
	}
	tmp, err := os.CreateTemp(dir, ".prfect-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(f.after)
	if err == nil {
		err = tmp.Chmod(f.mode)
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.path)
}

// SessionStart supplies instructions, never the broker's export lines.
func codexSessionStart(self string, in io.Reader, out io.Writer) {
	var input struct {
		ID string `json:"session_id"`
	}
	if json.NewDecoder(in).Decode(&input) != nil || input.ID == "" || !sessionKeyRe.MatchString("codex:"+input.ID) {
		return
	}
	prefix := "PRFECT_SESSION=" + shellQuote("codex:"+input.ID) + " "
	if inRex() {
		prefix = ""
	}
	context := fmt.Sprintf(`Use the inherited prfect broker for credentialed commands. If PRFECT_BROKER is unset, prefix each command that needs credentials with: _prfect_env=$(%s%s rex env) && eval "$_prfect_env" && unset _prfect_env &&
Never print the exports, credentials or placeholders. Respect denials and do not retry or bypass them.`, prefix, shellQuote(self))
	json.NewEncoder(out).Encode(map[string]any{"hookSpecificOutput": map[string]string{"hookEventName": "SessionStart", "additionalContext": context}})
}
