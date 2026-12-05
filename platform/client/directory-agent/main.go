// Run alongside a managed node: go run main.go -enable -state NODE_STATE -root EXPORT_DIR
// Requires Go 1.25+ on Windows, Linux or macOS. Only directory entry names and kinds leave the host.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode"
)

type state struct {
	URL   string `json:"control_url"`
	Token string `json:"device_token"`
	Node  string `json:"device_id"`
	Org   string `json:"org_id"`
}
type entry struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}
type listing struct {
	Entries   []entry `json:"entries"`
	Truncated bool    `json:"truncated"`
	Denied    bool    `json:"denied"`
}
type request struct {
	ID      string `json:"id"`
	Path    string `json:"path"`
	Node    string `json:"node_id"`
	Org     string `json:"org_id"`
	Expires int64  `json:"expires_at"`
}

func valid(s string) bool {
	return len(s) > 0 && len(s) <= 128 && filepath.IsLocal(s) && s != "." && s != ".." && !strings.HasSuffix(s, ".") && !strings.HasSuffix(s, " ") && !strings.ContainsAny(s, `/\:*?"<>|`) && strings.IndexFunc(s, unicode.IsControl) < 0
}
func enumerate(root *os.Root, relative string) listing {
	denied := listing{Entries: []entry{}, Denied: true}
	path := "."
	if len(relative) > 512 {
		return denied
	}
	if relative != "" {
		parts := strings.Split(relative, "/")
		if len(parts) > 8 {
			return denied
		}
		for _, s := range parts {
			if !valid(s) {
				return denied
			}
			path = filepath.Join(path, s)
			info, err := root.Lstat(path)
			if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return denied
			}
		}
	}
	// OpenRoot enforces confinement through races and rejects escaping reparse points.
	dir, err := root.OpenRoot(path)
	if err != nil {
		return denied
	}
	defer dir.Close()
	f, err := dir.Open(".")
	if err != nil {
		return denied
	}
	defer f.Close()
	entries, err := f.ReadDir(101)
	if err != nil && err != io.EOF {
		return denied
	}
	out := listing{Entries: []entry{}, Truncated: len(entries) > 100}
	for _, e := range entries[:min(len(entries), 100)] {
		if !valid(e.Name()) || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		kind := "file"
		if e.IsDir() {
			kind = "dir"
		} else if !e.Type().IsRegular() {
			continue
		}
		out.Entries = append(out.Entries, entry{e.Name(), kind})
	}
	sort.Slice(out.Entries, func(i, j int) bool { return out.Entries[i].Name < out.Entries[j].Name })
	return out
}
func cycle(c *http.Client, s state, root *os.Root) error {
	post := func(path string, body []byte) ([]byte, error) {
		req, err := http.NewRequest("POST", strings.TrimRight(s.URL, "/")+"/api/platform/v1/control/v2/directory/"+path, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+s.Token)
		req.Header.Set("Content-Type", "application/json")
		res, err := c.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != 200 {
			return nil, fmt.Errorf("control returned %d", res.StatusCode)
		}
		return io.ReadAll(io.LimitReader(res.Body, 4097))
	}
	raw, err := post("poll", nil)
	if err != nil {
		return err
	}
	var reply struct {
		Request *request `json:"request"`
	}
	if err = json.Unmarshal(raw, &reply); err != nil {
		return err
	}
	r := reply.Request
	if r == nil {
		return nil
	}
	if r.Org != s.Org || r.Node != s.Node || r.Expires <= time.Now().Unix() || len(r.ID) != 36 || strings.Trim(r.ID, "0123456789abcdef-") != "" {
		return errors.New("invalid request binding")
	}
	body, err := json.Marshal(enumerate(root, r.Path))
	if err != nil {
		return err
	}
	_, err = post("results/"+r.ID, body)
	return err
}

// Anchor the configured export to its directory handle. Compare each opened
// directory with its no-follow metadata so replacement with a link or another
// directory during startup fails closed.
func openExport(path string) (*os.Root, error) {
	path = filepath.Clean(path)
	volume := filepath.VolumeName(path)
	base := volume + string(filepath.Separator)
	if !filepath.IsAbs(path) || path == base || strings.HasPrefix(volume, `\\`) {
		return nil, errors.New("expected dedicated local export directory")
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return nil, err
	}
	for _, component := range strings.Split(strings.TrimPrefix(path, base), string(filepath.Separator)) {
		before, err := root.Lstat(component)
		if err != nil || !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
			root.Close()
			return nil, errors.New("root must be a direct directory")
		}
		next, err := root.OpenRoot(component)
		root.Close()
		if err != nil {
			return nil, err
		}
		after, err := next.Stat(".")
		if err != nil || !os.SameFile(before, after) {
			next.Close()
			return nil, errors.New("export directory changed during open")
		}
		root = next
	}
	return root, nil
}
func run() error {
	enabled := flag.Bool("enable", false, "explicitly enable read-only directory export")
	path := flag.String("root", "", "dedicated local export directory")
	identity := flag.String("state", "", "existing enrolled node state file")
	flag.Parse()
	if !*enabled || !filepath.IsAbs(*path) || filepath.Dir(filepath.Clean(*path)) == filepath.Clean(*path) || *identity == "" {
		return errors.New("specify -enable, -state and a dedicated absolute -root")
	}
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		return errors.New("unsupported platform")
	}
	root, err := openExport(*path)
	if err != nil {
		return err
	}
	defer root.Close()
	var s state
	raw, err := os.ReadFile(*identity)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(raw, &s); err != nil {
		return err
	}
	u, err := url.Parse(s.URL)
	if err != nil || u.Host == "" || u.User != nil || !(u.Scheme == "https" || (u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"))) || s.Token == "" || s.Node == "" || s.Org == "" {
		return errors.New("invalid node identity or control URL")
	}
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for {
		if err := cycle(client, s, root); err != nil {
			fmt.Fprintln(os.Stderr, "directory polling failed")
		}
		time.Sleep(3 * time.Second)
	}
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
