package quictransport

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	stunMagicCookie   uint32 = 0x2112A442
	stunHeaderSize           = 20
	stunBindingReq    uint16 = 0x0001
	stunBindingResp   uint16 = 0x0101
	attrMappedAddr    uint16 = 0x0001
	attrXORMappedAddr uint16 = 0x0020
)

var defaultSTUNServers = []string{
	"stun.l.google.com:19302",
	"stun.cloudflare.com:3478",
}

func resolveSTUNAddrs(ctx context.Context, servers []string, network string) []*net.UDPAddr {
	type res struct {
		addr *net.UDPAddr
	}
	ch := make(chan res, len(servers))
	var wg sync.WaitGroup
	for _, srv := range servers {
		host, portStr, err := net.SplitHostPort(srv)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			continue
		}
		if ip := net.ParseIP(host); ip != nil {
			if network == "ip4" && ip.To4() == nil {
				continue
			}
			ch <- res{addr: &net.UDPAddr{IP: ip, Port: port}}
			continue
		}
		wg.Add(1)
		go func(h string, p int) {
			defer wg.Done()
			ips, lErr := net.DefaultResolver.LookupIP(ctx, network, h)
			if lErr != nil || len(ips) == 0 {
				return
			}
			ch <- res{addr: &net.UDPAddr{IP: ips[0], Port: p}}
		}(host, port)
	}
	go func() {
		wg.Wait()
		close(ch)
	}()
	var addrs []*net.UDPAddr
	for r := range ch {
		if r.addr != nil {
			addrs = append(addrs, r.addr)
		}
	}
	return addrs
}

// STUNResult summarizes public endpoint discovery and NAT mapping behavior across
// multiple STUN servers. If two independent STUN servers observe different mapped
// ports (or IPs) for the same local UDP socket, SymmetricNAT is reported as true.
type STUNResult struct {
	PublicAddr   *net.UDPAddr
	SymmetricNAT bool
	Responses    int
}

const (
	stunTotalTimeout     = 700 * time.Millisecond
	stunSecondReplyGrace = 120 * time.Millisecond
)

// DiscoverPublicAddr sends an RFC 5389 STUN Binding Request from conn before QUIC
// attaches to it, returning the reflexive public UDP address mapped by the local NAT.
func DiscoverPublicAddr(ctx context.Context, conn *net.UDPConn) (*net.UDPAddr, error) {
	res, err := DiscoverPublicAddrInfo(ctx, conn)
	if err != nil {
		return nil, err
	}
	return res.PublicAddr, nil
}

// DiscoverPublicAddrInfo queries multiple STUN servers on conn to discover both the
// reflexive public UDP address and whether the local NAT exhibits Symmetric NAT behavior.
func DiscoverPublicAddrInfo(ctx context.Context, conn *net.UDPConn) (STUNResult, error) {
	return discoverPublicAddrFromServers(ctx, conn, defaultSTUNServers)
}

func discoverPublicAddrFromServers(ctx context.Context, conn *net.UDPConn, servers []string) (STUNResult, error) {
	if conn == nil {
		return STUNResult{}, errors.New("nil UDPConn for STUN")
	}
	stunCtx, cancel := context.WithTimeout(ctx, stunTotalTimeout)
	defer cancel()

	var txID [12]byte
	if _, err := rand.Read(txID[:]); err != nil {
		return STUNResult{}, err
	}
	req := make([]byte, stunHeaderSize)
	binary.BigEndian.PutUint16(req[0:2], stunBindingReq)
	binary.BigEndian.PutUint16(req[2:4], 0)
	binary.BigEndian.PutUint32(req[4:8], stunMagicCookie)
	copy(req[8:20], txID[:])

	resolved := resolveSTUNAddrs(stunCtx, servers, "ip4")
	sentCount := 0
	for _, rAddr := range resolved {
		if _, err := conn.WriteToUDP(req, rAddr); err == nil {
			sentCount++
		}
	}
	if sentCount == 0 {
		if stunCtx.Err() != nil {
			return STUNResult{}, stunCtx.Err()
		}
		return STUNResult{}, errors.New("no STUN server reachable")
	}

	deadline := time.Now().Add(stunTotalTimeout)
	if dl, ok := stunCtx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetReadDeadline(deadline)
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	buf := make([]byte, 1500)
	var result STUNResult
	seenServers := make(map[string]struct{}, sentCount)

	for {
		if stunCtx.Err() != nil {
			if result.PublicAddr != nil {
				return result, nil
			}
			return STUNResult{}, stunCtx.Err()
		}
		n, srcAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if result.PublicAddr != nil {
				return result, nil
			}
			return STUNResult{}, err
		}
		addr, ok := parseSTUNBindingResponse(buf[:n], txID)
		if !ok || addr == nil {
			continue
		}
		srcKey := ""
		if srcAddr != nil {
			srcKey = srcAddr.String()
		}
		if _, dup := seenServers[srcKey]; dup && srcKey != "" {
			continue
		}
		seenServers[srcKey] = struct{}{}
		result.Responses++

		if result.PublicAddr == nil {
			result.PublicAddr = addr
			if sentCount < 2 {
				return result, nil
			}
			// Wait briefly for a second STUN server response to detect Symmetric NAT.
			shortDL := time.Now().Add(stunSecondReplyGrace)
			if shortDL.Before(deadline) {
				deadline = shortDL
				_ = conn.SetReadDeadline(deadline)
			}
			continue
		}

		// Second distinct STUN server replied: compare mapped address/port.
		if addr.Port != result.PublicAddr.Port || !addr.IP.Equal(result.PublicAddr.IP) {
			result.SymmetricNAT = true
		}
		return result, nil
	}
}

func parseSTUNBindingResponse(pkt []byte, expectedTx [12]byte) (*net.UDPAddr, bool) {
	if len(pkt) < stunHeaderSize {
		return nil, false
	}
	msgType := binary.BigEndian.Uint16(pkt[0:2])
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	cookie := binary.BigEndian.Uint32(pkt[4:8])
	if msgType != stunBindingResp || cookie != stunMagicCookie {
		return nil, false
	}
	for i := range expectedTx {
		if pkt[8+i] != expectedTx[i] {
			return nil, false
		}
	}
	if stunHeaderSize+msgLen > len(pkt) {
		msgLen = len(pkt) - stunHeaderSize
	}

	attrs := pkt[stunHeaderSize : stunHeaderSize+msgLen]
	var fallback *net.UDPAddr
	for len(attrs) >= 4 {
		attrType := binary.BigEndian.Uint16(attrs[0:2])
		attrLen := int(binary.BigEndian.Uint16(attrs[2:4]))
		attrs = attrs[4:]
		if attrLen > len(attrs) {
			break
		}
		val := attrs[:attrLen]
		padded := (attrLen + 3) &^ 3
		if padded > len(attrs) {
			attrs = nil
		} else {
			attrs = attrs[padded:]
		}

		if attrType == attrXORMappedAddr && len(val) >= 8 {
			switch val[1] {
			case 0x01: // IPv4
				xPort := binary.BigEndian.Uint16(val[2:4]) ^ uint16(stunMagicCookie>>16)
				ip := make(net.IP, 4)
				binary.BigEndian.PutUint32(ip, binary.BigEndian.Uint32(val[4:8])^stunMagicCookie)
				return &net.UDPAddr{IP: ip, Port: int(xPort)}, true
			case 0x02: // IPv6 (RFC 5389 Section 15.2)
				if len(val) >= 20 {
					xPort := binary.BigEndian.Uint16(val[2:4]) ^ uint16(stunMagicCookie>>16)
					ip := make(net.IP, 16)
					var mask [16]byte
					binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
					copy(mask[4:16], expectedTx[:])
					for i := range 16 {
						ip[i] = val[4+i] ^ mask[i]
					}
					return &net.UDPAddr{IP: ip, Port: int(xPort)}, true
				}
			}
		}
		if attrType == attrMappedAddr && len(val) >= 8 {
			switch val[1] {
			case 0x01:
				port := int(binary.BigEndian.Uint16(val[2:4]))
				ip := net.IPv4(val[4], val[5], val[6], val[7]).To4()
				fallback = &net.UDPAddr{IP: ip, Port: port}
			case 0x02:
				if len(val) >= 20 {
					port := int(binary.BigEndian.Uint16(val[2:4]))
					ip := make(net.IP, 16)
					copy(ip, val[4:20])
					fallback = &net.UDPAddr{IP: ip, Port: port}
				}
			}
		}
	}
	return fallback, fallback != nil
}
