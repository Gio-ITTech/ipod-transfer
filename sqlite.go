package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
)

// A small read-only SQLite reader, enough to list the rows of ordinary tables
// in the iPod's music database, including changes still in the "-wal" file.

type sqliteDB struct {
	data   []byte
	wal    map[uint32][]byte
	ps, us int
}

type row map[string]any

func (r row) str(k string) string { s, _ := r[k].(string); return s }
func (r row) num(k string) int64  { n, _ := r[k].(int64); return n }

func openSqlite(data, wal []byte) (*sqliteDB, error) {
	if len(data) < 512 || string(data[:15]) != "SQLite format 3" {
		return nil, errors.New("not an SQLite database")
	}
	ps := int(binary.BigEndian.Uint16(data[16:]))
	if ps == 1 {
		ps = 65536
	}
	if ps < 512 || ps&(ps-1) != 0 {
		return nil, errors.New("bad page size")
	}
	db := &sqliteDB{data: data, ps: ps, us: ps - int(data[20]), wal: map[uint32][]byte{}}
	db.applyWAL(wal)
	return db, nil
}

func (db *sqliteDB) applyWAL(w []byte) {
	if len(w) < 32 || binary.BigEndian.Uint32(w)&^1 != 0x377f0682 || int(binary.BigEndian.Uint32(w[8:])) != db.ps {
		return
	}
	var bo binary.ByteOrder = binary.LittleEndian
	if w[3]&1 == 1 {
		bo = binary.BigEndian
	}
	var a, b uint32
	sum := func(p []byte) {
		for i := 0; i+8 <= len(p); i += 8 {
			a += bo.Uint32(p[i:]) + b
			b += bo.Uint32(p[i+4:]) + a
		}
	}
	sum(w[:24])
	pending := map[uint32][]byte{}
	for p := 32; p+24+db.ps <= len(w); p += 24 + db.ps {
		h, page := w[p:p+24], w[p+24:p+24+db.ps]
		sum(h[:8])
		sum(page)
		if string(h[8:16]) != string(w[16:24]) || binary.BigEndian.Uint32(h[16:]) != a || binary.BigEndian.Uint32(h[20:]) != b {
			return // leftover frames from an earlier log
		}
		pending[binary.BigEndian.Uint32(h)] = page
		if binary.BigEndian.Uint32(h[4:]) != 0 { // commit
			for k, v := range pending {
				db.wal[k] = v
			}
			clear(pending)
		}
	}
}

func (db *sqliteDB) page(n uint32) []byte {
	if p, ok := db.wal[n]; ok {
		return p
	}
	o := int(n-1) * db.ps
	return db.data[o : o+db.ps]
}

func varint(b []byte) (int64, int) {
	var v uint64
	for i := 0; i < 8; i++ {
		v = v<<7 | uint64(b[i]&127)
		if b[i] < 128 {
			return int64(v), i + 1
		}
	}
	return int64(v<<8 | uint64(b[8])), 9
}

func (db *sqliteDB) walk(n uint32, depth int, fn func(rowid int64, rec []any)) {
	if depth > 20 {
		panic("tree too deep")
	}
	p, h := db.page(n), 0
	if n == 1 {
		h = 100
	}
	kind, cells := p[h], int(binary.BigEndian.Uint16(p[h+3:]))
	switch kind {
	case 5:
		for i := 0; i < cells; i++ {
			c := int(binary.BigEndian.Uint16(p[h+12+2*i:]))
			db.walk(binary.BigEndian.Uint32(p[c:]), depth+1, fn)
		}
		db.walk(binary.BigEndian.Uint32(p[h+8:]), depth+1, fn)
	case 13:
		for i := 0; i < cells; i++ {
			c := int(binary.BigEndian.Uint16(p[h+8+2*i:]))
			size, k := varint(p[c:])
			c += k
			id, k := varint(p[c:])
			c += k
			fn(id, record(db.payload(p, c, int(size))))
		}
	default:
		panic(fmt.Sprintf("unexpected page type %d", kind))
	}
}

func (db *sqliteDB) payload(p []byte, c, size int) []byte {
	x := db.us - 35
	if size <= x {
		return p[c : c+size]
	}
	if size > maxMessage {
		panic("oversized record")
	}
	m := (db.us-12)*32/255 - 23
	local := m + (size-m)%(db.us-4)
	if local > x {
		local = m
	}
	out := append(make([]byte, 0, size), p[c:c+local]...)
	next := binary.BigEndian.Uint32(p[c+local:])
	for len(out) < size {
		o := db.page(next)
		next = binary.BigEndian.Uint32(o)
		out = append(out, o[4:4+min(size-len(out), db.us-4)]...)
	}
	return out
}

func record(b []byte) []any {
	hl, p := varint(b)
	d := int(hl)
	var out []any
	for p < int(hl) {
		t, k := varint(b[p:])
		p += k
		switch {
		case t == 0:
			out = append(out, nil)
		case t <= 6:
			n := []int{0, 1, 2, 3, 4, 6, 8}[t]
			v := int64(beInt(b[d : d+n]))
			s := 64 - 8*n
			out = append(out, v<<s>>s)
			d += n
		case t == 7:
			out = append(out, math.Float64frombits(binary.BigEndian.Uint64(b[d:])))
			d += 8
		case t == 8 || t == 9:
			out = append(out, t-8)
		case t >= 12 && t%2 == 0:
			n := int(t-12) / 2
			out = append(out, b[d:d+n])
			d += n
		case t >= 13:
			n := int(t-13) / 2
			out = append(out, string(b[d:d+n]))
			d += n
		default:
			panic("bad column type")
		}
	}
	return out
}

// columns reads column names out of a CREATE TABLE statement.
func columns(sql string) (names []string, rowidCol int) {
	rowidCol = -1
	i, j := strings.IndexByte(sql, '('), strings.LastIndexByte(sql, ')')
	if i < 0 || j < i {
		return
	}
	depth, start, body := 0, 0, sql[i+1:j]+","
	var quote byte
	for k := 0; k < len(body); k++ {
		ch := body[k]
		switch {
		case quote != 0:
			if ch == quote {
				quote = 0
			}
		case ch == '\'' || ch == '"' || ch == '`':
			quote = ch
		case ch == '(':
			depth++
		case ch == ')':
			depth--
		case ch == ',' && depth == 0:
			f := strings.Fields(body[start:k])
			start = k + 1
			if len(f) == 0 {
				continue
			}
			up := strings.ToUpper(f[0])
			if cut := strings.IndexByte(up, '('); cut >= 0 {
				up = up[:cut]
			}
			switch up {
			case "PRIMARY", "UNIQUE", "CHECK", "FOREIGN", "CONSTRAINT":
				continue
			}
			if len(f) >= 4 && strings.EqualFold(f[1], "INTEGER") && strings.EqualFold(f[2], "PRIMARY") && strings.EqualFold(f[3], "KEY") {
				rowidCol = len(names)
			}
			names = append(names, strings.ToLower(strings.Trim(f[0], "\"`[]'")))
		}
	}
	return
}

func (db *sqliteDB) table(name string) (rows []row, err error) {
	defer func() {
		if r := recover(); r != nil {
			rows, err = nil, fmt.Errorf("music database: %v", r)
		}
	}()
	var root int64
	var sql string
	db.walk(1, 0, func(_ int64, r []any) {
		if len(r) >= 5 && r[0] == "table" && r[1] == name {
			root, _ = r[3].(int64)
			sql, _ = r[4].(string)
		}
	})
	if root == 0 {
		return nil, fmt.Errorf("music database has no %q table", name)
	}
	cols, idCol := columns(sql)
	db.walk(uint32(root), 0, func(id int64, r []any) {
		m := make(row, len(cols))
		for i, c := range cols {
			if i < len(r) {
				m[c] = r[i]
			}
			if i == idCol {
				m[c] = id
			}
		}
		rows = append(rows, m)
	})
	return rows, nil
}
