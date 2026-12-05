package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestDirectoryCycle(t *testing.T) {
	path := t.TempDir()
	root, err := openExport(path)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err = os.Mkdir(filepath.Join(path, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(path, "sub", "visible.txt"), []byte("private content"), 0600); err != nil {
		t.Fatal(err)
	}
	r := request{"11111111-1111-1111-1111-111111111111", "sub", "a", "org", time.Now().Unix() + 40}
	var received listing
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.Header.Get("Authorization") != "Bearer example" {
			t.Error("missing binding")
		}
		if q.URL.Path == "/api/platform/v1/control/v2/directory/poll" {
			json.NewEncoder(w).Encode(map[string]any{"request": r})
			return
		}
		posts++
		if err := json.NewDecoder(q.Body).Decode(&received); err != nil {
			t.Error(err)
		}
		fmt.Fprint(w, "{}")
	}))
	defer server.Close()
	s := state{server.URL, "example", "a", "org"}
	if err := cycle(server.Client(), s, root); err != nil {
		t.Fatal(err)
	}
	if received.Denied || len(received.Entries) != 1 || received.Entries[0] != (entry{"visible.txt", "file"}) {
		t.Fatal(received)
	}
	r.Node = "b"
	if cycle(server.Client(), s, root) == nil {
		t.Fatal("accepted other node")
	}
	r.Node = "a"
	r.Org = "other"
	if cycle(server.Client(), s, root) == nil {
		t.Fatal("accepted other org")
	}
	r.Org = "org"
	r.Expires = 0
	if cycle(server.Client(), s, root) == nil || posts != 1 {
		t.Fatal("accepted expired request")
	}
	for _, p := range []string{"..", "../sub", "sub/..", "/", "C:/Windows", "sub\\other", "//host/share", "sub//folder"} {
		if !enumerate(root, p).Denied {
			t.Fatal(p)
		}
	}
	outside := t.TempDir()
	link := filepath.Join(path, "link")
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, outside).CombinedOutput(); err != nil {
			t.Fatalf("junction: %v %s", err, out)
		}
	} else if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	if !enumerate(root, "link").Denied {
		t.Fatal("escaped through link")
	}
	for i := 0; i < 105; i++ {
		f, err := os.Create(filepath.Join(path, fmt.Sprint(i)))
		if err != nil {
			t.Fatal(err)
		}
		f.Close()
	}
	got := enumerate(root, "")
	if !got.Truncated || len(got.Entries) > 100 {
		t.Fatal("unbounded result")
	}
}
