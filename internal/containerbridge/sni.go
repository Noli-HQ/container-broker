package containerbridge

import (
	"encoding/binary"
	"errors"
	"io"
	"strings"
)

var (
	ErrInvalidClientHello = errors.New("not a valid TLS ClientHello record")
	ErrMissingSNI         = errors.New("TLS ClientHello missing SNI host_name extension")
)

const maxClientHelloRecordBytes = 16384 + 5

// ReadClientHelloRecord reads one complete TLS handshake record (up to 16 KiB payload) from r,
// returning both the raw bytes (to replay upstream unchanged) and the parsed lowercase SNI hostname.
func ReadClientHelloRecord(r io.Reader) ([]byte, string, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, "", err
	}
	if hdr[0] != 0x16 {
		return nil, "", ErrInvalidClientHello
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen < 42 || 5+recLen > maxClientHelloRecordBytes {
		return nil, "", ErrInvalidClientHello
	}
	raw := make([]byte, 5+recLen)
	copy(raw[:5], hdr[:])
	if _, err := io.ReadFull(r, raw[5:]); err != nil {
		return nil, "", err
	}
	sni, err := ParseClientHelloSNI(raw)
	if err != nil {
		return raw, "", err
	}
	return raw, sni, nil
}

// ParseClientHelloSNI extracts the lowercase SNI hostname (extension 0x0000, name_type 0)
// from a complete TLS Handshake ClientHello record.
func ParseClientHelloSNI(buf []byte) (string, error) {
	if len(buf) < 5 || buf[0] != 0x16 {
		return "", ErrInvalidClientHello
	}
	recLen := int(binary.BigEndian.Uint16(buf[3:5]))
	if len(buf) < 5+recLen || recLen < 42 {
		return "", ErrInvalidClientHello
	}
	if buf[5] != 0x01 { // HandshakeType.client_hello
		return "", ErrInvalidClientHello
	}
	hsLen := int(buf[6])<<16 | int(buf[7])<<8 | int(buf[8])
	if 4+hsLen > recLen {
		return "", ErrInvalidClientHello
	}
	end := 5 + 4 + hsLen
	pos := 5 + 4 + 2 + 32 // handshake hdr(4) + legacy_version(2) + random(32)
	if pos >= end {
		return "", ErrInvalidClientHello
	}
	sidLen := int(buf[pos])
	pos += 1 + sidLen
	if pos+2 > end {
		return "", ErrInvalidClientHello
	}
	csLen := int(binary.BigEndian.Uint16(buf[pos : pos+2]))
	pos += 2 + csLen
	if pos >= end {
		return "", ErrInvalidClientHello
	}
	compLen := int(buf[pos])
	pos += 1 + compLen
	if pos+2 > end {
		return "", ErrMissingSNI
	}
	extTotal := int(binary.BigEndian.Uint16(buf[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotal
	if extEnd > end {
		return "", ErrInvalidClientHello
	}
	var foundSNI string
	seenSNIExt := false
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(buf[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(buf[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return "", ErrInvalidClientHello
		}
		if extType == 0x0000 { // server_name (RFC 6066: at most one extension, at most one host_name)
			if seenSNIExt || extLen < 2 {
				return "", ErrInvalidClientHello
			}
			seenSNIExt = true
			listLen := int(binary.BigEndian.Uint16(buf[pos : pos+2]))
			sp := pos + 2
			spEnd := sp + listLen
			if spEnd > pos+extLen || listLen == 0 {
				return "", ErrInvalidClientHello
			}
			for sp+3 <= spEnd {
				nameType := buf[sp]
				nameLen := int(binary.BigEndian.Uint16(buf[sp+1 : sp+3]))
				sp += 3
				if sp+nameLen > spEnd {
					return "", ErrInvalidClientHello
				}
				if nameType == 0 {
					if nameLen == 0 || foundSNI != "" {
						return "", ErrInvalidClientHello
					}
					foundSNI = strings.ToLower(string(buf[sp : sp+nameLen]))
				}
				sp += nameLen
			}
			if sp != spEnd {
				return "", ErrInvalidClientHello
			}
		}
		pos += extLen
	}
	if foundSNI == "" {
		return "", ErrMissingSNI
	}
	return foundSNI, nil
}
