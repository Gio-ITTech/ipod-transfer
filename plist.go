package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

type dict = map[string]any

// ---- writing (XML) ----

func plistEncode(v any) []byte {
	var b bytes.Buffer
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n" +
		`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n" +
		`<plist version="1.0">`)
	plistWrite(&b, v)
	b.WriteString("</plist>\n")
	return b.Bytes()
}

func plistWrite(b *bytes.Buffer, v any) {
	switch x := v.(type) {
	case dict:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString("<dict>")
		for _, k := range keys {
			b.WriteString("<key>")
			xml.EscapeText(b, []byte(k))
			b.WriteString("</key>")
			plistWrite(b, x[k])
		}
		b.WriteString("</dict>")
	case []any:
		b.WriteString("<array>")
		for _, e := range x {
			plistWrite(b, e)
		}
		b.WriteString("</array>")
	case string:
		b.WriteString("<string>")
		xml.EscapeText(b, []byte(x))
		b.WriteString("</string>")
	case []byte:
		b.WriteString("<data>" + base64.StdEncoding.EncodeToString(x) + "</data>")
	case bool:
		if x {
			b.WriteString("<true/>")
		} else {
			b.WriteString("<false/>")
		}
	case int:
		fmt.Fprintf(b, "<integer>%d</integer>", x)
	case int64:
		fmt.Fprintf(b, "<integer>%d</integer>", x)
	default:
		panic(fmt.Sprintf("plist: cannot encode %T", v))
	}
}

// ---- reading (XML or binary) ----

func plistDecode(data []byte) (v any, err error) {
	if bytes.HasPrefix(data, []byte("bplist00")) {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("damaged binary plist: %v", r)
			}
		}()
		return bplistDecode(data)
	}
	d := xml.NewDecoder(bytes.NewReader(bytes.TrimRight(data, "\x00")))
	d.Strict = false
	for {
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		if s, ok := t.(xml.StartElement); ok && s.Name.Local != "plist" {
			return plistValue(d, s)
		}
	}
}

func plistDict(data []byte) (dict, error) {
	v, err := plistDecode(data)
	if err != nil {
		return nil, err
	}
	m, ok := v.(dict)
	if !ok {
		return nil, errors.New("plist is not a dictionary")
	}
	return m, nil
}

func plistValue(d *xml.Decoder, s xml.StartElement) (any, error) {
	switch s.Name.Local {
	case "dict", "array":
		m, a, key := dict{}, []any{}, ""
		for {
			t, err := d.Token()
			if err != nil {
				return nil, err
			}
			switch e := t.(type) {
			case xml.EndElement:
				if s.Name.Local == "dict" {
					return m, nil
				}
				return a, nil
			case xml.StartElement:
				if e.Name.Local == "key" {
					if err := d.DecodeElement(&key, &e); err != nil {
						return nil, err
					}
					continue
				}
				v, err := plistValue(d, e)
				if err != nil {
					return nil, err
				}
				if s.Name.Local == "dict" {
					m[key] = v
				} else {
					a = append(a, v)
				}
			}
		}
	}
	var txt string
	if err := d.DecodeElement(&txt, &s); err != nil && err != io.EOF {
		return nil, err
	}
	switch s.Name.Local {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "integer":
		t := strings.TrimSpace(txt)
		n, err := strconv.ParseInt(t, 0, 64)
		if err != nil {
			u, err2 := strconv.ParseUint(t, 0, 64)
			if err2 != nil {
				return nil, err
			}
			n = int64(u)
		}
		return n, nil
	case "real":
		return strconv.ParseFloat(strings.TrimSpace(txt), 64)
	case "data":
		return base64.StdEncoding.DecodeString(strings.Join(strings.Fields(txt), ""))
	}
	return txt, nil
}

func beInt(b []byte) (n uint64) {
	for _, c := range b {
		n = n<<8 | uint64(c)
	}
	return
}

func bplistDecode(b []byte) (any, error) {
	t := b[len(b)-32:]
	offSize, refSize := int(t[6]), int(t[7])
	top, table := int(beInt(t[16:24])), int(beInt(t[24:32]))
	var obj func(i, depth int) any
	obj = func(i, depth int) any {
		if depth > 32 {
			panic("nested too deeply")
		}
		p := int(beInt(b[table+i*offSize : table+(i+1)*offSize]))
		kind, n := b[p]>>4, int(b[p]&15)
		p++
		if kind >= 4 && n == 15 && kind != 8 {
			w := 1 << (b[p] & 15)
			n = int(beInt(b[p+1 : p+1+w]))
			p += 1 + w
		}
		ref := func(j int) int { return int(beInt(b[p+j*refSize : p+(j+1)*refSize])) }
		switch kind {
		case 0:
			return n == 9
		case 1:
			return int64(beInt(b[p : p+1<<n]))
		case 2, 3:
			if n == 2 {
				return float64(math.Float32frombits(binary.BigEndian.Uint32(b[p:])))
			}
			return math.Float64frombits(binary.BigEndian.Uint64(b[p:]))
		case 4:
			return append([]byte(nil), b[p:p+n]...)
		case 5:
			return string(b[p : p+n])
		case 6:
			u := make([]uint16, n)
			for j := range u {
				u[j] = binary.BigEndian.Uint16(b[p+2*j:])
			}
			return string(utf16.Decode(u))
		case 10:
			a := make([]any, n)
			for j := range a {
				a[j] = obj(ref(j), depth+1)
			}
			return a
		case 13:
			m := dict{}
			for j := 0; j < n; j++ {
				k, _ := obj(ref(j), depth+1).(string)
				m[k] = obj(ref(n+j), depth+1)
			}
			return m
		}
		return nil
	}
	return obj(top, 0), nil
}
