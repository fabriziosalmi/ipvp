package main

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"time"
)

const (
	dnsTypeA    uint16 = 1
	dnsTypeTXT  uint16 = 16
	dnsTypeAAAA uint16 = 28
	dnsTypeSRV  uint16 = 33
	dnsClassIN  uint16 = 1
)

type dnsQuestion struct {
	Name  string
	QType uint16
	QCls  uint16
}

func parseDNSQuestion(pkt []byte) (uint16, dnsQuestion, int, error) {
	if len(pkt) < 12 {
		return 0, dnsQuestion{}, 0, errors.New("dns packet too short")
	}
	id := binary.BigEndian.Uint16(pkt[0:2])
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount == 0 {
		return id, dnsQuestion{}, 12, errors.New("no dns question")
	}
	off := 12
	var labels []string
	for {
		if off >= len(pkt) {
			return id, dnsQuestion{}, off, errors.New("truncated dns name")
		}
		l := int(pkt[off])
		off++
		if l == 0 {
			break
		}
		if l&0xc0 != 0 {
			return id, dnsQuestion{}, off, errors.New("dns compression pointers not allowed in question")
		}
		if off+l > len(pkt) {
			return id, dnsQuestion{}, off, errors.New("truncated dns label")
		}
		labels = append(labels, string(pkt[off:off+l]))
		off += l
	}
	if off+4 > len(pkt) {
		return id, dnsQuestion{}, off, errors.New("truncated dns qtype/qclass")
	}
	q := dnsQuestion{
		Name:  strings.ToLower(strings.Join(labels, ".")),
		QType: binary.BigEndian.Uint16(pkt[off : off+2]),
		QCls:  binary.BigEndian.Uint16(pkt[off+2 : off+4]),
	}
	return id, q, off + 4, nil
}

func encodeDNSName(name string) []byte {
	name = strings.Trim(strings.ToLower(name), ".")
	if name == "" {
		return []byte{0}
	}
	out := make([]byte, 0, len(name)+2)
	for _, lbl := range strings.Split(name, ".") {
		if len(lbl) > 63 {
			lbl = lbl[:63]
		}
		out = append(out, byte(len(lbl)))
		out = append(out, lbl...)
	}
	out = append(out, 0)
	return out
}

func appendDNSRR(dst []byte, name string, rtype uint16, ttl uint32, rdata []byte) []byte {
	dst = append(dst, encodeDNSName(name)...)
	var hdr [10]byte
	binary.BigEndian.PutUint16(hdr[0:2], rtype)
	binary.BigEndian.PutUint16(hdr[2:4], dnsClassIN)
	binary.BigEndian.PutUint32(hdr[4:8], ttl)
	binary.BigEndian.PutUint16(hdr[8:10], uint16(len(rdata)))
	dst = append(dst, hdr[:]...)
	dst = append(dst, rdata...)
	return dst
}

func buildDNSResponse(req []byte, q dnsQuestion, qEnd int, rcode byte, rec *ServiceRecord) []byte {
	var resp []byte
	var hdr [12]byte
	copy(hdr[0:2], req[0:2])
	// QR=1, AA=1, RD copied, RA=1
	hdr[2] = 0x84 | (req[2] & 0x01)
	hdr[3] = 0x80 | (rcode & 0x0f)
	binary.BigEndian.PutUint16(hdr[4:6], 1) // QDCOUNT

	var answers []byte
	var anCount uint16

	if rec != nil && rcode == 0 {
		ttl := rec.TTL
		if ttl == 0 {
			ttl = 30
		}
		eps := SortEndpoints(rec.Endpoints)
		switch q.QType {
		case dnsTypeA:
			for _, ep := range eps {
				if ep.Family() == 4 {
					answers = appendDNSRR(answers, q.Name, dnsTypeA, ttl, ep.Addr.AsSlice())
					anCount++
				}
			}
		case dnsTypeAAAA:
			for _, ep := range eps {
				if ep.Family() == 6 {
					answers = appendDNSRR(answers, q.Name, dnsTypeAAAA, ttl, ep.Addr.AsSlice())
					anCount++
				}
			}
		case dnsTypeSRV:
			targetName := rec.FullName + ".ipvp"
			for _, ep := range eps {
				var rdata []byte
				var pwp [6]byte
				binary.BigEndian.PutUint16(pwp[0:2], ep.Priority)
				binary.BigEndian.PutUint16(pwp[2:4], ep.Weight)
				binary.BigEndian.PutUint16(pwp[4:6], ep.Port)
				rdata = append(rdata, pwp[:]...)
				rdata = append(rdata, encodeDNSName(targetName)...)
				answers = appendDNSRR(answers, q.Name, dnsTypeSRV, ttl, rdata)
				anCount++
			}
		case dnsTypeTXT:
			port := uint16(0)
			if len(eps) > 0 {
				port = eps[0].Port
			}
			txt := fmt.Sprintf("ipvp=v1;zone=%s;proto=%s;port=%d;pin=%s",
				ZoneID(rec.RootPubKey), ProtoName(rec.Proto), port, hex.EncodeToString(rec.TargetPubKey))
			// Split TXT into <=255-byte chunks per RFC 1035.
			var rdata []byte
			for len(txt) > 0 {
				n := len(txt)
				if n > 255 {
					n = 255
				}
				rdata = append(rdata, byte(n))
				rdata = append(rdata, txt[:n]...)
				txt = txt[n:]
			}
			answers = appendDNSRR(answers, q.Name, dnsTypeTXT, ttl, rdata)
			anCount++
		}
	}

	binary.BigEndian.PutUint16(hdr[6:8], anCount)
	resp = append(resp, hdr[:]...)
	resp = append(resp, req[12:qEnd]...)
	resp = append(resp, answers...)
	return resp
}

// HandleDNSQuery resolves a single RFC 1035 query packet against IPVP (*.ipvp).
func HandleDNSQuery(req []byte, resolver func(name string) (ServiceRecord, error)) ([]byte, error) {
	_, q, qEnd, err := parseDNSQuestion(req)
	if err != nil {
		return nil, err
	}
	if q.QCls != dnsClassIN {
		return buildDNSResponse(req, q, qEnd, 1 /* FORMERR */, nil), nil
	}
	if !strings.HasSuffix(q.Name, ".ipvp") {
		return buildDNSResponse(req, q, qEnd, 3 /* NXDOMAIN */, nil), nil
	}
	lookup := strings.TrimSuffix(q.Name, ".ipvp")
	rec, err := resolver(lookup)
	if err != nil {
		return buildDNSResponse(req, q, qEnd, 3 /* NXDOMAIN */, nil), nil
	}
	return buildDNSResponse(req, q, qEnd, 0 /* NOERROR */, &rec), nil
}

// ServeDNSBridge listens on UDP (default 127.0.0.1:5353) and answers *.ipvp queries.
func ServeDNSBridge(
	listenAddr string,
	peers []string,
	mcastAddr string,
	hostsPath string,
	timeout time.Duration,
	stop <-chan struct{},
	netCipher ...*NetCipher,
) error {
	var nc *NetCipher
	if len(netCipher) > 0 {
		nc = netCipher[0]
	}
	uaddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", uaddr)
	if err != nil {
		return err
	}
	defer conn.Close()
	log.Printf("[ipvp-dns] listening on udp %s for *.ipvp (peers=%v, mcast=%q, private=%v)", conn.LocalAddr(), peers, mcastAddr, nc != nil)

	const maxDNSInFlight = 64
	sem := make(chan struct{}, maxDNSInFlight)
	petnames := NewPetnameStore(hostsPath)

	buf := make([]byte, 1500)
	for {
		select {
		case <-stop:
			return nil
		default:
		}
		_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		select {
		case sem <- struct{}{}:
		default:
			continue // Drop excess DNS packets when handler pool is saturated.
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go func(raw []byte, dst *net.UDPAddr) {
			defer func() { <-sem }()
			resp, err := HandleDNSQuery(raw, func(name string) (ServiceRecord, error) {
				expanded := petnames.Expand(name)
				rec, _, err := ResolveNameWithCipher(expanded, peers, timeout, mcastAddr, nc)
				return rec, err
			})
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(resp, dst)
		}(pkt, raddr)
	}
}
