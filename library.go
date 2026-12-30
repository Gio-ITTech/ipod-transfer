package main

import (
	"encoding/binary"
	"errors"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

type Song struct {
	ID          int    `json:"id"`
	Title       string `json:"title"`
	Artist      string `json:"artist"`
	AlbumArtist string `json:"albumArtist"`
	Album       string `json:"album"`
	Track       int    `json:"track"`
	Disc        int    `json:"disc"`
	Seconds     int    `json:"seconds"`
	Size        int64  `json:"size"`
	Ext         string `json:"ext"`
	Protected   bool   `json:"protected"`
	path        string
}

var audioExt = map[string]bool{".mp3": true, ".m4a": true, ".m4p": true, ".m4b": true, ".aac": true,
	".wav": true, ".aif": true, ".aiff": true, ".aifc": true, ".alac": true, ".flac": true, ".caf": true, ".aa": true, ".aax": true}

const libraryDB = "iTunes_Control/iTunes/MediaLibrary.sqlitedb"

// readLibrary returns what the iPod's own music database says about each file, keyed by lower-case path.
func readLibrary(a *afc) (map[string]Song, error) {
	data, err := a.ReadFile(libraryDB)
	if err != nil {
		return nil, err
	}
	wal, _ := a.ReadFile(libraryDB + "-wal")
	return parseLibrary(data, wal)
}

func parseLibrary(data, wal []byte) (map[string]Song, error) {
	db, err := openSqlite(data, wal)
	if err != nil {
		return nil, err
	}
	names := func(table, id, col string) map[int64]string {
		m := map[int64]string{}
		rows, _ := db.table(table)
		for _, r := range rows {
			m[r.num(id)] = r.str(col)
		}
		return m
	}
	extra, err := db.table("item_extra")
	if err != nil {
		return nil, err
	}
	items, err := db.table("item")
	if err != nil {
		return nil, err
	}
	base := names("base_location", "base_location_id", "path")
	artist := names("item_artist", "item_artist_pid", "item_artist")
	albumArtist := names("album_artist", "album_artist_pid", "album_artist")
	album := names("album", "album_pid", "album")
	byID := make(map[int64]row, len(extra))
	for _, e := range extra {
		byID[e.num("item_pid")] = e
	}
	out := map[string]Song{}
	for _, it := range items {
		e := byID[it.num("item_pid")]
		loc := e.str("location")
		if loc == "" {
			continue
		}
		ms, ok := e["total_time_ms"].(int64)
		if !ok {
			f, _ := e["total_time_ms"].(float64)
			ms = int64(f)
		}
		p := path.Join(base[it.num("base_location_id")], loc)
		out[strings.ToLower(strings.TrimPrefix(p, "/"))] = Song{
			Title: e.str("title"), Artist: artist[it.num("item_artist_pid")],
			AlbumArtist: albumArtist[it.num("album_artist_pid")], Album: album[it.num("album_pid")],
			Track: int(it.num("track_number")), Disc: int(it.num("disc_number")),
			Seconds: int(ms / 1000), Size: e.num("file_size"),
		}
	}
	return out, nil
}

func fill(to *string, from string) {
	if *to == "" {
		*to = from
	}
}

func isStatus(err error) bool { var s afcStatus; return errors.As(err, &s) }

// scanSongs lists every audio file actually stored on the iPod.
func scanSongs(a *afc, progress func(done, total int)) ([]Song, error) {
	lib, err := readLibrary(a)
	note("music database: %d songs, error: %v", len(lib), err)
	if err != nil && !isStatus(err) && lib == nil {
		if _, e := a.ReadDir("/"); e != nil {
			return nil, err // connection lost, not merely an unreadable database
		}
	}
	var files []string
	add := func(dir string) error {
		names, err := a.ReadDir(dir)
		if isStatus(err) {
			return nil
		}
		for _, n := range names {
			if audioExt[strings.ToLower(path.Ext(n))] && !strings.HasPrefix(n, ".") {
				files = append(files, dir+"/"+n)
			}
		}
		return err
	}
	dirs, err := a.ReadDir("iTunes_Control/Music")
	if err != nil && !isStatus(err) {
		return nil, err
	}
	for _, d := range dirs {
		if !strings.HasPrefix(d, ".") {
			if err := add("iTunes_Control/Music/" + d); err != nil {
				return nil, err
			}
		}
	}
	if err := add("Purchases"); err != nil {
		return nil, err
	}
	songs := make([]Song, 0, len(files))
	for i, f := range files {
		progress(i, len(files))
		s, known := lib[strings.ToLower(f)]
		if !known || s.Title == "" {
			t := readTags(a, f)
			t.Size = s.Size
			s = t
		} else if s.Artist == "" || s.Album == "" {
			// Older iOS lays out its database differently, so fill gaps from the file.
			t := readTags(a, f)
			fill(&s.Artist, t.Artist)
			fill(&s.AlbumArtist, t.AlbumArtist)
			fill(&s.Album, t.Album)
			if s.Track == 0 {
				s.Track = t.Track
			}
			if s.Disc == 0 {
				s.Disc = t.Disc
			}
		}
		if s.Size <= 0 {
			if s.Size, err = a.Size(f); err != nil {
				if isStatus(err) {
					continue
				}
				return nil, err
			}
		}
		s.path, s.Ext = f, strings.ToLower(path.Ext(f))
		s.Protected = s.Ext == ".m4p" || s.Ext == ".aa" || s.Ext == ".aax"
		if s.Title == "" {
			s.Title = strings.TrimSuffix(path.Base(f), path.Ext(f))
		}
		songs = append(songs, s)
	}
	sort.SliceStable(songs, func(i, j int) bool {
		a, b := songs[i], songs[j]
		for _, c := range [][2]string{{a.folderArtist(), b.folderArtist()}, {a.Album, b.Album}} {
			if x, y := strings.ToLower(c[0]), strings.ToLower(c[1]); x != y {
				return x < y
			}
		}
		if a.Disc != b.Disc {
			return a.Disc < b.Disc
		}
		if a.Track != b.Track {
			return a.Track < b.Track
		}
		return strings.ToLower(a.Title) < strings.ToLower(b.Title)
	})
	for i := range songs {
		songs[i].ID = i
	}
	return songs, nil
}

func (s Song) folderArtist() string {
	if s.AlbumArtist != "" {
		return s.AlbumArtist
	}
	return s.Artist
}

// ---- tags inside the files, for songs the database doesn't describe ----

func readTags(a *afc, p string) (s Song) {
	f, err := a.Open(p)
	if err != nil {
		return
	}
	defer f.Close()
	size, _ := a.Size(p)
	return parseTags(f, size)
}

func parseTags(f io.ReaderAt, size int64) (s Song) {
	defer func() { recover() }() // a damaged tag just means a less helpful name
	h := make([]byte, 12)
	if _, err := f.ReadAt(h, 0); err != nil {
		return
	}
	if string(h[:3]) == "ID3" {
		id3(f, h, &s)
	} else if string(h[4:8]) == "ftyp" {
		mp4(f, 0, size, &s, 0)
	}
	return
}

func set(s *Song, key, v string) {
	v = strings.TrimSpace(strings.SplitN(v, "\x00", 2)[0])
	n, _ := strconv.Atoi(strings.SplitN(v, "/", 2)[0])
	switch key {
	case "TIT2", "TT2", "\xa9nam":
		s.Title = v
	case "TPE1", "TP1", "\xa9ART":
		s.Artist = v
	case "TPE2", "TP2", "aART":
		s.AlbumArtist = v
	case "TALB", "TAL", "\xa9alb":
		s.Album = v
	case "TRCK", "TRK":
		s.Track = n
	case "TPOS", "TPA":
		s.Disc = n
	}
}

func id3(f io.ReaderAt, h []byte, s *Song) {
	sync := func(b []byte) int { return int(b[0])<<21 | int(b[1])<<14 | int(b[2])<<7 | int(b[3]) }
	b := make([]byte, min(sync(h[6:10]), 16<<20))
	n, _ := f.ReadAt(b, 10)
	b = b[:n]
	ver, p := h[3], 0
	if h[5]&0x40 != 0 && ver == 3 {
		p = 4 + int(beInt(b[:4]))
	} else if h[5]&0x40 != 0 && ver == 4 {
		p = sync(b)
	}
	il, hl := 4, 10
	if ver == 2 {
		il, hl = 3, 6
	}
	for p+hl < len(b) && b[p] != 0 {
		id := string(b[p : p+il])
		var size int
		switch ver {
		case 2:
			size = int(beInt(b[p+3 : p+6]))
		case 3:
			size = int(beInt(b[p+4 : p+8]))
		default:
			size = sync(b[p+4:])
		}
		p += hl
		if size <= 0 || p+size > len(b) {
			return
		}
		if id[0] == 'T' {
			set(s, id, id3Text(b[p:p+size]))
		}
		p += size
	}
}

func id3Text(b []byte) string {
	enc, b := b[0], b[1:]
	switch enc {
	case 1, 2:
		big := enc == 2
		if len(b) >= 2 && b[0] == 0xff && b[1] == 0xfe {
			big, b = false, b[2:]
		} else if len(b) >= 2 && b[0] == 0xfe && b[1] == 0xff {
			big, b = true, b[2:]
		}
		u := make([]uint16, len(b)/2)
		for i := range u {
			if big {
				u[i] = binary.BigEndian.Uint16(b[2*i:])
			} else {
				u[i] = binary.LittleEndian.Uint16(b[2*i:])
			}
		}
		return string(utf16.Decode(u))
	case 3:
		return string(b)
	}
	r := make([]rune, len(b))
	for i, c := range b {
		r[i] = rune(c)
	}
	return string(r)
}

func mp4(f io.ReaderAt, p, end int64, s *Song, depth int) {
	h := make([]byte, 16)
	for p+8 <= end && depth < 8 {
		if n, _ := f.ReadAt(h, p); n < 8 {
			return
		}
		size, hl, id := int64(binary.BigEndian.Uint32(h)), int64(8), string(h[4:8])
		if size == 1 {
			size, hl = int64(binary.BigEndian.Uint64(h[8:])), 16
		} else if size == 0 {
			size = end - p
		}
		if size < hl || p+size > end {
			return
		}
		switch id {
		case "moov", "udta", "ilst":
			mp4(f, p+hl, p+size, s, depth+1)
		case "meta":
			mp4(f, p+hl+4, p+size, s, depth+1)
		case "\xa9nam", "\xa9ART", "aART", "\xa9alb", "trkn", "disk":
			if size > hl+16 && size < 1<<16 {
				b := make([]byte, size-hl-16) // skip the inner "data" header
				f.ReadAt(b, p+hl+16)
				if id == "trkn" && len(b) >= 4 {
					s.Track = int(b[2])<<8 | int(b[3])
				} else if id == "disk" && len(b) >= 4 {
					s.Disc = int(b[2])<<8 | int(b[3])
				} else {
					set(s, id, string(b))
				}
			}
		}
		p += size
	}
}
