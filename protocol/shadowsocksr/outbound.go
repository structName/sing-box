package shadowsocksr

import (
	"context"
	"net"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	shadowsocksr "github.com/v2rayA/shadowsocksR"
	"github.com/v2rayA/shadowsocksR/obfs"
	"github.com/v2rayA/shadowsocksR/protocol"
	"github.com/v2rayA/shadowsocksR/ssr"
	"github.com/v2rayA/shadowsocksR/streamCipher"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.ShadowsocksROutboundOptions](registry, C.TypeShadowsocksR, NewOutbound)
}

type Outbound struct {
	outbound.Adapter
	logger     logger.ContextLogger
	dialer     N.Dialer
	serverAddr M.Socksaddr

	method        string
	password      string
	obfsMethod    string
	obfsParam     string
	protoMethod   string
	protoParam    string

	// Shared state across connections (same SSR server reuses AuthData/ObfsData)
	mu           sync.Mutex
	obfsData     interface{}
	protocolData interface{}
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.ShadowsocksROutboundOptions) (adapter.Outbound, error) {
	// Validate cipher method
	_, err := streamCipher.NewStreamCipher(options.Method, options.Password)
	if err != nil {
		return nil, E.Cause(err, "create SSR cipher")
	}

	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}

	// Pre-initialize shared AuthData for protocol (shared across connections)
	protocolData := new(protocol.AuthData)

	return &Outbound{
		Adapter:      outbound.NewAdapterWithDialerOptions(C.TypeShadowsocksR, tag, options.Network.Build(), options.DialerOptions),
		logger:       logger,
		dialer:       outboundDialer,
		serverAddr:   options.ServerOptions.Build(),
		method:       options.Method,
		password:     options.Password,
		obfsMethod:   options.Obfs,
		obfsParam:    options.ObfsParam,
		protoMethod:  options.Protocol,
		protoParam:   options.ProtocolParam,
		protocolData: protocolData,
	}, nil
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination

	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
	case N.NetworkUDP:
		return nil, E.New("SSR does not support UDP")
	}

	// 1. Dial TCP to server
	outConn, err := h.dialer.DialContext(ctx, N.NetworkTCP, h.serverAddr)
	if err != nil {
		return nil, err
	}

	// 2. Create stream cipher
	cipher, err := streamCipher.NewStreamCipher(h.method, h.password)
	if err != nil {
		outConn.Close()
		return nil, E.Cause(err, "SSR create cipher")
	}

	// 3. Create SSR connection with cipher
	ssrConn := shadowsocksr.NewSSTCPConn(outConn, cipher)

	// 4. Get server host:port for obfs/protocol
	serverHost := h.serverAddr.AddrString()
	serverPort := h.serverAddr.Port

	// 5. Setup obfs
	ssrConn.IObfs = obfs.NewObfs(h.obfsMethod)
	obfsServerInfo := &ssr.ServerInfo{
		Host:   serverHost,
		Port:   serverPort,
		TcpMss: 1460,
		Param:  h.obfsParam,
	}
	ssrConn.IObfs.SetServerInfo(obfsServerInfo)

	// 6. Setup protocol
	ssrConn.IProtocol = protocol.NewProtocol(h.protoMethod)
	protocolServerInfo := &ssr.ServerInfo{
		Host:   serverHost,
		Port:   serverPort,
		TcpMss: 1460,
		Param:  h.protoParam,
	}
	ssrConn.IProtocol.SetServerInfo(protocolServerInfo)

	// 7. Initialize shared obfs/protocol data
	h.mu.Lock()
	if h.obfsData == nil {
		h.obfsData = ssrConn.IObfs.GetData()
	}
	ssrConn.IObfs.SetData(h.obfsData)

	ssrConn.IProtocol.SetData(h.protocolData)
	h.mu.Unlock()

	// 8. Write SOCKS5 address header (destination)
	addrHeader := serializeAddress(destination)
	_, err = ssrConn.Write(addrHeader)
	if err != nil {
		ssrConn.Close()
		return nil, E.Cause(err, "SSR send address")
	}

	return ssrConn, nil
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, E.New("SSR does not support UDP")
}

// serializeAddress creates a SOCKS5-style address header for SSR.
func serializeAddress(dest M.Socksaddr) []byte {
	if dest.IsFqdn() {
		domain := dest.Fqdn
		buf := make([]byte, 1+1+len(domain)+2)
		buf[0] = 0x03
		buf[1] = byte(len(domain))
		copy(buf[2:], domain)
		buf[2+len(domain)] = byte(dest.Port >> 8)
		buf[2+len(domain)+1] = byte(dest.Port)
		return buf
	} else if dest.Addr.Is4() {
		ip := dest.Addr.As4()
		buf := make([]byte, 1+4+2)
		buf[0] = 0x01
		copy(buf[1:5], ip[:])
		buf[5] = byte(dest.Port >> 8)
		buf[6] = byte(dest.Port)
		return buf
	} else {
		ip := dest.Addr.As16()
		buf := make([]byte, 1+16+2)
		buf[0] = 0x04
		copy(buf[1:17], ip[:])
		buf[17] = byte(dest.Port >> 8)
		buf[18] = byte(dest.Port)
		return buf
	}
}

