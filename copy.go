package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode"
)

// safeName makes text usable as a Windows file or folder name.
func safeName(s, fallback string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case strings.ContainsRune(`<>:"/\|?*`, r):
			return '_'
		case unicode.IsControl(r):
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 80 {
		s = string(r[:80])
	}
	s = strings.TrimRight(strings.TrimSpace(s), ". ")
	if s == "" {
		return fallback
	}
	stem := strings.ToUpper(strings.TrimSpace(strings.SplitN(s, ".", 2)[0]))
	switch stem {
	case "CON", "PRN", "AUX", "NUL":
		return "_" + s
	}
	if len(stem) == 4 && (stem[:3] == "COM" || stem[:3] == "LPT") && stem[3] >= '0' && stem[3] <= '9' {
		return "_" + s
	}
	return s
}

// targetPath is where a song goes, without its extension.
func targetPath(s Song, layout string) string {
	artist := safeName(s.folderArtist(), "Unknown Artist")
	title := safeName(s.Title, "Untitled")
	if layout == "flat" {
		if s.Artist == "" {
			return title
		}
		return safeName(s.Artist, "Unknown Artist") + " - " + title
	}
	if s.Track > 0 {
		title = fmt.Sprintf("%02d %s", s.Track, title)
		if s.Disc > 1 {
			title = fmt.Sprintf("%d-%s", s.Disc, title)
		}
	}
	return filepath.Join(artist, safeName(s.Album, "Unknown Album"), title)
}

var errFull = errors.New("the drive you're copying to is full")

type copyResult int

const (
	copied copyResult = iota
	already
)

// copySong copies one file. It never overwrites: an identical-size copy from an
// earlier run counts as done, anything else gets a number added to its name.
func copySong(ctx context.Context, a *afc, s Song, root, layout string, used map[string]bool, onBytes func(int64)) (copyResult, error) {
	src, err := a.Open(s.path)
	if err != nil {
		return 0, err
	}
	defer src.Close()
	size, err := a.Size(s.path)
	if err != nil {
		return 0, err
	}
	stem := filepath.Join(root, targetPath(s, layout))
	dst := stem + s.Ext
	for n := 2; ; n++ {
		if !used[strings.ToLower(dst)] {
			st, err := os.Stat(dst)
			if err != nil {
				break
			}
			if !st.IsDir() && st.Size() == size {
				used[strings.ToLower(dst)] = true
				onBytes(size)
				return already, nil
			}
		}
		dst = fmt.Sprintf("%s (%d)%s", stem, n, s.Ext)
	}
	used[strings.ToLower(dst)] = true
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return 0, err
	}
	tmp := dst + ".part"
	out, err := os.Create(tmp)
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp) // no-op once renamed
	var total int64
	buf := make([]byte, 512<<10)
	for {
		if err = ctx.Err(); err != nil {
			break
		}
		var n int
		n, err = src.Read(buf)
		if n > 0 {
			if _, werr := out.Write(buf[:n]); werr != nil {
				err = werr
				if errors.Is(werr, syscall.Errno(112)) || errors.Is(werr, syscall.ENOSPC) {
					err = errFull
				}
				break
			}
			total += int64(n)
			onBytes(int64(n))
		}
		if err != nil {
			break
		}
	}
	if cerr := out.Close(); err == io.EOF {
		err = cerr
	}
	if err != nil {
		return 0, err
	}
	if total != size {
		return 0, fmt.Errorf("only %d of %d bytes arrived", total, size)
	}
	return copied, os.Rename(tmp, dst)
}
