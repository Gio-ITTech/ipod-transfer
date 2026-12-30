package main

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/subtle"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
)

// A minimal SSL 3.0 / TLS 1.0 client for iPods with iOS 3 to 9, whose servers
// hang up on modern handshakes. The traffic never leaves the USB cable.

const (
	verSSL3  = 0x0300
	verTLS10 = 0x0301
)

type oldSuite struct {
	id          uint16
	mac         func() hash.Hash
	keyLen, iv  int
	streamCrypt bool
	block       func([]byte) (cipher.Block, error)
}

var oldSuites = []oldSuite{
	{0x002f, sha1.New, 16, 16, false, aes.NewCipher},
	{0x0035, sha1.New, 32, 16, false, aes.NewCipher},
	{0x000a, sha1.New, 24, 8, false, des.NewTripleDESCipher},
	{0x0005, sha1.New, 16, 0, true, nil},
	{0x0004, md5.New, 16, 0, true, nil},
}

type halfConn struct {
	on     bool
	suite  *oldSuite
	key    []byte // MAC key
	seq    uint64
	cbc    cipher.BlockMode
	stream cipher.Stream
}

type legacyConn struct {
	net.Conn
	ver        uint16
	in, out    halfConn
	buf        []byte // decrypted application data
	hs         []byte // handshake bytes not yet parsed
	transcript []byte
	eof        bool
}

func (h *halfConn) mac(ver uint16, typ byte, data []byte) []byte {
	var hd [13]byte
	binary.BigEndian.PutUint64(hd[:], h.seq)
	hd[8] = typ
	if ver == verSSL3 {
		binary.BigEndian.PutUint16(hd[9:], uint16(len(data)))
		n := 40
		if h.suite.mac().Size() == 16 {
			n = 48
		}
		return ssl3Hash(h.suite.mac, n, h.key, append(append([]byte{}, hd[:11]...), data...), nil)
	}
	binary.BigEndian.PutUint16(hd[9:], ver)
	binary.BigEndian.PutUint16(hd[11:], uint16(len(data)))
	m := hmac.New(h.suite.mac, h.key)
	m.Write(hd[:])
	m.Write(data)
	return m.Sum(nil)
}

// ssl3Hash is H(key + pad2 + H(key + pad1 + msg)) for MACs, or, given a
// transcript, H(key + pad2 + H(transcript + msg + key + pad1)).
func ssl3Hash(h func() hash.Hash, pad int, key, msg, transcript []byte) []byte {
	p1, p2 := bytes.Repeat([]byte{0x36}, pad), bytes.Repeat([]byte{0x5c}, pad)
	i := h()
	if transcript == nil {
		i.Write(key)
		i.Write(p1)
		i.Write(msg)
	} else {
		i.Write(transcript)
		i.Write(msg)
		i.Write(key)
		i.Write(p1)
	}
	o := h()
	o.Write(key)
	o.Write(p2)
	o.Write(i.Sum(nil))
	return o.Sum(nil)
}

func (c *legacyConn) writeRecord(typ byte, data []byte) error {
	if c.out.on {
		data = append(append([]byte{}, data...), c.out.mac(c.ver, typ, data)...)
		c.out.seq++
		if c.out.cbc != nil {
			bs := c.out.suite.iv
			n := bs - len(data)%bs
			data = append(data, bytes.Repeat([]byte{byte(n - 1)}, n)...)
			c.out.cbc.CryptBlocks(data, data)
		} else {
			c.out.stream.XORKeyStream(data, data)
		}
	}
	r := []byte{typ, byte(c.ver >> 8), byte(c.ver), byte(len(data) >> 8), byte(len(data))}
	_, err := c.Conn.Write(append(r, data...))
	return err
}

func (c *legacyConn) readRecord() (byte, []byte, error) {
	h := make([]byte, 5)
	if _, err := io.ReadFull(c.Conn, h); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(h[3:]))
	if h[1] != 3 || n > 1<<14+2048 {
		return 0, nil, fmt.Errorf("unexpected data % x", h)
	}
	d := make([]byte, n)
	if _, err := io.ReadFull(c.Conn, d); err != nil {
		return 0, nil, io.ErrUnexpectedEOF
	}
	if c.in.on {
		bad := errors.New("damaged encrypted data")
		if c.in.cbc != nil {
			bs := c.in.suite.iv
			if n == 0 || n%bs != 0 {
				return 0, nil, bad
			}
			c.in.cbc.CryptBlocks(d, d)
			p := int(d[n-1]) + 1
			if p > n {
				return 0, nil, bad
			}
			d = d[:n-p]
		} else {
			c.in.stream.XORKeyStream(d, d)
		}
		ms := c.in.suite.mac().Size()
		if len(d) < ms {
			return 0, nil, bad
		}
		body, got := d[:len(d)-ms], d[len(d)-ms:]
		if subtle.ConstantTimeCompare(got, c.in.mac(c.ver, h[0], body)) != 1 {
			return 0, nil, bad
		}
		c.in.seq++
		d = body
	}
	if h[0] == 21 && len(d) >= 2 {
		if d[1] == 0 {
			return 0, nil, io.EOF
		}
		if d[0] == 2 {
			return 0, nil, fmt.Errorf("the iPod sent alert %d", d[1])
		}
	}
	return h[0], d, nil
}

func (c *legacyConn) sendHandshake(typ byte, body []byte) error {
	m := append([]byte{typ, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	c.transcript = append(c.transcript, m...)
	for len(m) > 0 {
		n := min(len(m), 1<<14)
		if err := c.writeRecord(22, m[:n]); err != nil {
			return err
		}
		m = m[n:]
	}
	return nil
}

func (c *legacyConn) nextHandshake() (byte, []byte, error) {
	for {
		if len(c.hs) >= 4 {
			n := 4 + int(beInt(c.hs[1:4]))
			if n > 1<<18 {
				return 0, nil, errors.New("oversized handshake")
			}
			if len(c.hs) >= n {
				m := c.hs[:n]
				c.hs = c.hs[n:]
				if m[0] == 0 { // HelloRequest
					continue
				}
				c.transcript = append(c.transcript, m...)
				return m[0], m[4:], nil
			}
		}
		t, d, err := c.readRecord()
		if err != nil {
			return 0, nil, err
		}
		if t == 21 {
			continue
		}
		if t != 22 {
			return 0, nil, fmt.Errorf("unexpected record type %d", t)
		}
		c.hs = append(c.hs, d...)
	}
}

func tlsPRF(secret []byte, label string, seed []byte, n int) []byte {
	out := make([]byte, n)
	half := (len(secret) + 1) / 2
	p := func(h func() hash.Hash, s []byte) {
		sd := append([]byte(label), seed...)
		sum := func(b ...[]byte) []byte {
			m := hmac.New(h, s)
			for _, x := range b {
				m.Write(x)
			}
			return m.Sum(nil)
		}
		a := sd
		for i := 0; i < n; {
			a = sum(a)
			for _, x := range sum(a, sd) {
				if i < n {
					out[i] ^= x
					i++
				}
			}
		}
	}
	p(md5.New, secret[:half])
	p(sha1.New, secret[len(secret)-half:])
	return out
}

func ssl3KDF(secret, r1, r2 []byte, n int) (out []byte) {
	for i := 1; len(out) < n; i++ {
		s := sha1.New()
		s.Write(bytes.Repeat([]byte{byte('A' + i - 1)}, i))
		s.Write(secret)
		s.Write(r1)
		s.Write(r2)
		m := md5.New()
		m.Write(secret)
		m.Write(s.Sum(nil))
		out = m.Sum(out)
	}
	return out[:n]
}

func (c *legacyConn) finished(master []byte, client bool) []byte {
	if c.ver == verSSL3 {
		who := []byte("SRVR")
		if client {
			who = []byte("CLNT")
		}
		return append(ssl3Hash(md5.New, 48, master, who, c.transcript), ssl3Hash(sha1.New, 40, master, who, c.transcript)...)
	}
	label := "server finished"
	if client {
		label = "client finished"
	}
	return tlsPRF(master, label, transcriptHash(c.transcript), 12)
}

func transcriptHash(t []byte) []byte {
	m, s := md5.Sum(t), sha1.Sum(t)
	return append(m[:], s[:]...)
}

func pemDER(b []byte) []byte {
	if p, _ := pem.Decode(bytes.TrimRight(b, "\x00")); p != nil {
		return p.Bytes
	}
	return b
}

func hostKey(pair dict) (*rsa.PrivateKey, error) {
	b, _ := pair["HostPrivateKey"].([]byte)
	der := pemDER(b)
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	if r, ok := k.(*rsa.PrivateKey); ok {
		return r, nil
	}
	return nil, errors.New("unsupported pairing key")
}

func serverKey(der []byte, pair dict) (*rsa.PublicKey, error) {
	crt, err := x509.ParseCertificate(der)
	if err == nil {
		if k, ok := crt.PublicKey.(*rsa.PublicKey); ok {
			return k, nil
		}
	}
	if b, ok := pair["DevicePublicKey"].([]byte); ok {
		if k, e := x509.ParsePKCS1PublicKey(pemDER(b)); e == nil {
			return k, nil
		}
	}
	return nil, fmt.Errorf("can't read the iPod's certificate (%v)", err)
}

func startLegacy(raw net.Conn, pair dict, offer uint16) (net.Conn, error) {
	key, err := hostKey(pair)
	if err != nil {
		return nil, err
	}
	crt, _ := pair["HostCertificate"].([]byte)
	hostDER := pemDER(crt)
	c := &legacyConn{Conn: raw, ver: offer}

	cr := make([]byte, 32)
	rand.Read(cr)
	hello := append([]byte{byte(offer >> 8), byte(offer)}, cr...)
	hello = append(hello, 0, 0, byte(2*len(oldSuites)))
	for _, s := range oldSuites {
		hello = binary.BigEndian.AppendUint16(hello, s.id)
	}
	hello = append(hello, 1, 0)
	if err := c.sendHandshake(1, hello); err != nil {
		return nil, err
	}

	var sr []byte
	var suite *oldSuite
	var pub *rsa.PublicKey
	wantCert := false
	for done := false; !done; {
		t, b, err := c.nextHandshake()
		if err != nil {
			return nil, err
		}
		short := errors.New("malformed handshake")
		switch t {
		case 2:
			if len(b) < 35 || len(b) < 38+int(b[34]) {
				return nil, short
			}
			c.ver = binary.BigEndian.Uint16(b)
			if c.ver != verSSL3 && c.ver != verTLS10 || c.ver > offer {
				return nil, fmt.Errorf("the iPod chose version %#x", c.ver)
			}
			sr = b[2:34]
			id := binary.BigEndian.Uint16(b[35+int(b[34]):])
			for i := range oldSuites {
				if oldSuites[i].id == id {
					suite = &oldSuites[i]
				}
			}
			if suite == nil {
				return nil, fmt.Errorf("the iPod chose cipher %#x", id)
			}
		case 11:
			if len(b) < 6 {
				return nil, short
			}
			n := int(beInt(b[3:6]))
			if len(b) < 6+n {
				return nil, short
			}
			if pub, err = serverKey(b[6:6+n], pair); err != nil {
				return nil, err
			}
		case 13:
			wantCert = true
		case 14:
			done = true
		default:
			return nil, fmt.Errorf("unexpected handshake message %d", t)
		}
	}
	if suite == nil || pub == nil {
		return nil, errors.New("incomplete handshake")
	}

	if wantCert {
		n := len(hostDER)
		l := func(n int) []byte { return []byte{byte(n >> 16), byte(n >> 8), byte(n)} }
		if err := c.sendHandshake(11, append(append(l(n+3), l(n)...), hostDER...)); err != nil {
			return nil, err
		}
	}
	pre := make([]byte, 48)
	rand.Read(pre)
	pre[0], pre[1] = byte(offer>>8), byte(offer)
	enc, err := rsa.EncryptPKCS1v15(rand.Reader, pub, pre)
	if err != nil {
		return nil, err
	}
	if c.ver != verSSL3 {
		enc = append([]byte{byte(len(enc) >> 8), byte(len(enc))}, enc...)
	}
	if err := c.sendHandshake(16, enc); err != nil {
		return nil, err
	}
	var master, kb []byte
	need := 2 * (suite.mac().Size() + suite.keyLen + suite.iv)
	if c.ver == verSSL3 {
		master = ssl3KDF(pre, cr, sr, 48)
		kb = ssl3KDF(master, sr, cr, need)
	} else {
		master = tlsPRF(pre, "master secret", append(append([]byte{}, cr...), sr...), 48)
		kb = tlsPRF(master, "key expansion", append(append([]byte{}, sr...), cr...), need)
	}
	if wantCert {
		d := transcriptHash(c.transcript)
		if c.ver == verSSL3 {
			d = append(ssl3Hash(md5.New, 48, master, nil, c.transcript), ssl3Hash(sha1.New, 40, master, nil, c.transcript)...)
		}
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.MD5SHA1, d)
		if err != nil {
			return nil, err
		}
		if err := c.sendHandshake(15, append([]byte{byte(len(sig) >> 8), byte(len(sig))}, sig...)); err != nil {
			return nil, err
		}
	}
	take := func(n int) (b []byte) { b, kb = kb[:n], kb[n:]; return }
	ms := suite.mac().Size()
	cm, sm, ck, sk, ci, si := take(ms), take(ms), take(suite.keyLen), take(suite.keyLen), take(suite.iv), take(suite.iv)
	out, in := halfConn{suite: suite, key: cm, on: true}, halfConn{suite: suite, key: sm, on: true}
	if suite.streamCrypt {
		out.stream, _ = rc4.NewCipher(ck)
		in.stream, _ = rc4.NewCipher(sk)
	} else {
		a, _ := suite.block(ck)
		b, _ := suite.block(sk)
		out.cbc, in.cbc = cipher.NewCBCEncrypter(a, ci), cipher.NewCBCDecrypter(b, si)
	}
	if err := c.writeRecord(20, []byte{1}); err != nil {
		return nil, err
	}
	c.out = out
	if err := c.sendHandshake(20, c.finished(master, true)); err != nil {
		return nil, err
	}
	want := c.finished(master, false)
	for {
		t, _, err := c.readRecord()
		if err != nil {
			return nil, err
		}
		if t == 20 {
			break
		}
		if t != 21 {
			return nil, fmt.Errorf("unexpected record type %d", t)
		}
	}
	c.in = in
	t, b, err := c.nextHandshake()
	if err != nil {
		return nil, err
	}
	if t != 20 || subtle.ConstantTimeCompare(b, want) != 1 {
		return nil, errors.New("the iPod's handshake didn't check out")
	}
	c.transcript = nil
	return c, nil
}

func (c *legacyConn) Read(p []byte) (int, error) {
	for len(c.buf) == 0 {
		if c.eof {
			return 0, io.EOF
		}
		t, d, err := c.readRecord()
		if err != nil {
			c.eof = err == io.EOF
			return 0, err
		}
		if t == 23 {
			c.buf = d
		}
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

func (c *legacyConn) Write(p []byte) (int, error) {
	n := 0
	for len(p) > 0 {
		k := min(len(p), 1<<14)
		if err := c.writeRecord(23, p[:k]); err != nil {
			return n, err
		}
		n += k
		p = p[k:]
	}
	return n, nil
}
