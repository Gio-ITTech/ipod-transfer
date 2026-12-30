//go:debug tlssha1=1
//go:debug rsa1024min=0

// iPod Transfer copies music from an iPod touch to a PC over USB.
// It only ever reads from the iPod.
package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

//go:embed ui/index.html
var page string

type failure struct {
	Title  string `json:"title"`
	Reason string `json:"reason"`
}

type state struct {
	Phase     string    `json:"phase"` // idle, scanning, ready, copying
	Error     string    `json:"error"`
	Details   string    `json:"details"`
	ErrorCode string    `json:"errorCode"`
	Device    string    `json:"device"`
	OS        string    `json:"os"`
	Library   int       `json:"library"` // changes when a new song list is available
	Done      int       `json:"done"`
	Total     int       `json:"total"`
	Bytes     int64     `json:"bytes"`
	AllBytes  int64     `json:"allBytes"`
	Current   string    `json:"current"`
	Copied    int       `json:"copied"`
	Skipped   int       `json:"skipped"`
	Failed    []failure `json:"failed"`
	Finished  string    `json:"finished"` // "", done, cancelled, stopped
	Folder    string    `json:"folder"`
}

type app struct {
	mu       sync.Mutex
	st       state
	songs    []Song
	cancel   context.CancelFunc
	lastSeen time.Time
	token    string
}

func (p *app) update(f func(*state)) { p.mu.Lock(); f(&p.st); p.mu.Unlock() }

func (p *app) fail(err error) {
	trace.Lock()
	details := strings.Join(trace.lines, "\n") + "\n" + err.Error()
	trace.Unlock()
	p.update(func(s *state) {
		s.Details = details
		s.Error, s.ErrorCode = err.Error(), "other"
		var u *userError
		if errors.As(err, &u) {
			s.ErrorCode = u.Code
		}
	})
}

// begin moves into a busy phase unless something is already running.
func (p *app) begin(phase string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.st.Phase == "scanning" || p.st.Phase == "copying" {
		return false
	}
	p.st.Phase = phase
	p.st.Error, p.st.ErrorCode, p.st.Finished, p.st.Current = "", "", "", ""
	p.st.Done, p.st.Total, p.st.Bytes, p.st.AllBytes = 0, 0, 0, 0
	return true
}

func (p *app) scan() {
	end := "idle"
	defer func() { p.update(func(s *state) { s.Phase = end }) }()
	a, info, err := openDevice()
	if err != nil {
		p.fail(err)
		return
	}
	defer a.Close()
	p.update(func(s *state) { s.Device, s.OS = info.Name, info.OS })
	songs, err := scanSongs(a, func(d, t int) { p.update(func(s *state) { s.Done, s.Total = d, t }) })
	if err != nil {
		p.fail(fmt.Errorf("the connection dropped while reading the song list (%w)", err))
		return
	}
	p.mu.Lock()
	p.songs = songs
	p.st.Library++
	p.mu.Unlock()
	end = "ready"
}

func (p *app) copy(ctx context.Context, songs []Song, root, layout string) {
	finished := "done"
	defer func() {
		p.update(func(s *state) { s.Phase, s.Finished, s.Current = "ready", finished, "" })
	}()
	if err := os.MkdirAll(root, 0o755); err != nil {
		finished = "stopped"
		p.fail(fmt.Errorf("can't use that folder: %w", err))
		return
	}
	a, _, err := openDevice()
	if err != nil {
		finished = "stopped"
		p.fail(err)
		return
	}
	defer func() { a.Close() }()
	used := map[string]bool{}
	for _, s := range songs {
		p.update(func(st *state) { st.Current = s.Title })
		var got int64
		add := func(n int64) { got += n; p.update(func(st *state) { st.Bytes += n }) }
		res, err := copySong(ctx, a, s, root, layout, used, add)
		if ctx.Err() != nil {
			finished = "cancelled"
			return
		}
		if errors.Is(err, errFull) {
			finished = "stopped"
			p.fail(err)
			return
		}
		p.update(func(st *state) {
			st.Done++
			st.Bytes += s.Size - got
			switch {
			case err != nil:
				st.Failed = append(st.Failed, failure{s.Title, err.Error()})
			case res == already:
				st.Skipped++
			default:
				st.Copied++
			}
		})
		if err != nil && !isStatus(err) {
			// Either this file or the whole link is bad; a fresh connection tells which.
			a.Close()
			b, _, err := openDevice()
			if err != nil {
				finished = "stopped"
				p.fail(err)
				return
			}
			a = b
		}
	}
}

func (p *app) handler(quit chan<- struct{}) http.Handler {
	api := http.NewServeMux()
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	api.HandleFunc("GET /api/state", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		s := p.st
		s.Failed = append([]failure{}, s.Failed...)
		p.mu.Unlock()
		reply(w, s)
	})
	api.HandleFunc("GET /api/songs", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		s := append([]Song{}, p.songs...)
		p.mu.Unlock()
		reply(w, s)
	})
	api.HandleFunc("POST /api/scan", func(w http.ResponseWriter, r *http.Request) {
		if p.begin("scanning") {
			go p.scan()
		}
	})
	api.HandleFunc("POST /api/copy", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			IDs            []int
			Folder, Layout string
		}
		if json.NewDecoder(r.Body).Decode(&q) != nil || !filepath.IsAbs(q.Folder) {
			http.Error(w, `Enter a full folder path, such as C:\Users\you\Music`, 400)
			return
		}
		p.mu.Lock()
		var pick []Song
		var total int64
		for _, id := range q.IDs {
			if id >= 0 && id < len(p.songs) {
				pick = append(pick, p.songs[id])
				total += p.songs[id].Size
			}
		}
		p.mu.Unlock()
		if len(pick) == 0 || !p.begin("copying") {
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		p.mu.Lock()
		p.cancel = cancel
		p.st.Total, p.st.AllBytes, p.st.Folder = len(pick), total, q.Folder
		p.st.Copied, p.st.Skipped, p.st.Failed = 0, 0, nil
		p.mu.Unlock()
		go p.copy(ctx, pick, filepath.Clean(q.Folder), q.Layout)
	})
	api.HandleFunc("POST /api/cancel", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		if p.cancel != nil {
			p.cancel()
		}
		p.mu.Unlock()
	})
	api.HandleFunc("POST /api/browse", func(w http.ResponseWriter, r *http.Request) {
		reply(w, map[string]string{"folder": pickFolder()})
	})
	api.HandleFunc("POST /api/open", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		f := p.st.Folder
		p.mu.Unlock()
		if f != "" {
			openFolder(f)
		}
	})
	api.HandleFunc("POST /api/quit", func(w http.ResponseWriter, r *http.Request) {
		select {
		case quit <- struct{}{}:
		default:
		}
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only this app's own window may talk to it, never a website open elsewhere.
		if h, _, _ := net.SplitHostPort(r.Host); h != "127.0.0.1" {
			http.Error(w, "forbidden", 403)
			return
		}
		if r.URL.Path == "/" && r.URL.Query().Get("t") == p.token {
			home, _ := os.UserHomeDir()
			def, _ := json.Marshal(filepath.Join(home, "Music", "iPod"))
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Frame-Options", "DENY")
			fmt.Fprint(w, strings.Replace(page, `"%DEFAULT_FOLDER%"`, string(def), 1))
			return
		}
		if r.Header.Get("X-Token") != p.token {
			http.Error(w, "forbidden", 403)
			return
		}
		p.mu.Lock()
		p.lastSeen = time.Now()
		p.mu.Unlock()
		api.ServeHTTP(w, r)
	})
}

func main() {
	b := make([]byte, 16)
	rand.Read(b)
	p := &app{token: hex.EncodeToString(b), lastSeen: time.Now(), st: state{Phase: "idle"}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.Exit(1)
	}
	quit := make(chan struct{}, 1)
	go http.Serve(ln, p.handler(quit))
	url := fmt.Sprintf("http://%s/?t=%s", ln.Addr(), p.token)
	if len(os.Args) > 1 && os.Args[1] == "-print" { // used by the tests
		fmt.Println(url)
	} else {
		openWindow(url)
	}
	for {
		select {
		case <-quit:
			// Let a copy in progress stop cleanly so no partial file is left.
			p.mu.Lock()
			if p.cancel != nil {
				p.cancel()
			}
			p.mu.Unlock()
			for i := 0; i < 50; i++ {
				p.mu.Lock()
				busy := p.st.Phase == "copying"
				p.mu.Unlock()
				if !busy {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			return
		case <-time.After(5 * time.Second):
			// The window was closed: stop running, but let a copy finish first.
			p.mu.Lock()
			idle := time.Since(p.lastSeen) > 3*time.Minute && p.st.Phase != "copying"
			p.mu.Unlock()
			if idle {
				return
			}
		}
	}
}
