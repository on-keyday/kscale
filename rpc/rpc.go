package rpc

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/on-keyday/kscale/rpc/wire"
	"github.com/on-keyday/objtrsf/trsf"
)

// RPCManager は protobuf 経路の per-service per-method dispatcher を保持する。
// plugin 生成の Register*Server 関数が RegisterMethod / RegisterStreamMethod
// 経由で登録する。unary と server-streaming は別 map に保持し、HandleService が
// 同一 lookup で両者を捌く。
type RPCManager struct {
	lock          sync.RWMutex
	methods       map[string]map[string]MethodHandler       // service -> method -> unary handler
	streamMethods map[string]map[string]StreamMethodHandler // service -> method -> server-streaming handler

	// HeaderTimeout / RequestTimeout bound how long HandleService waits for the
	// caller's header, and for the header plus the request body; zero takes
	// DefaultHeaderTimeout / DefaultRequestTimeout. Set before serving.
	HeaderTimeout  time.Duration
	RequestTimeout time.Duration
}

// MethodHandler は unary per-method dispatcher。body は length-prefix で読み出された
// request の protobuf bytes。返り値はそのまま response として length-prefix で
// 書き戻される。
type MethodHandler = func(ctx context.Context, body []byte) ([]byte, error)

// StreamMethodHandler は server-streaming per-method dispatcher。reqBody は
// length-prefix で読み出された request の protobuf bytes。handler は send を
// 任意回呼んで response を 1 件ずつ stream し、nil を返すと HandleService が
// stream_end マーカ (frame.bgn の RPCStatus_StreamEnd) を書いて正常終端する。
// handler が non-nil error を返した場合はその時点で error status frame を書いて
// 終端する (途中まで送った response はそのまま client に届く)。
type StreamMethodHandler = func(ctx context.Context, reqBody []byte, send func(respBody []byte) error) error

// Registry は plugin 生成の Register*Server 関数が呼び出す登録口。
// *RPCManager が実装する。
type Registry interface {
	RegisterMethod(service, method string, h MethodHandler)
	RegisterStreamMethod(service, method string, h StreamMethodHandler)
}

func NewRPCManager() *RPCManager {
	return &RPCManager{
		methods:       make(map[string]map[string]MethodHandler),
		streamMethods: make(map[string]map[string]StreamMethodHandler),
	}
}

func (c *RPCManager) RegisterMethod(service, method string, h MethodHandler) {
	c.lock.Lock()
	defer c.lock.Unlock()
	methods, ok := c.methods[service]
	if !ok {
		methods = make(map[string]MethodHandler)
		c.methods[service] = methods
	}
	methods[method] = h
}

func (c *RPCManager) RegisterStreamMethod(service, method string, h StreamMethodHandler) {
	c.lock.Lock()
	defer c.lock.Unlock()
	methods, ok := c.streamMethods[service]
	if !ok {
		methods = make(map[string]StreamMethodHandler)
		c.streamMethods[service] = methods
	}
	methods[method] = h
}

func (c *RPCManager) lookupMethod(service, method string) (MethodHandler, bool) {
	c.lock.RLock()
	defer c.lock.RUnlock()
	methods, ok := c.methods[service]
	if !ok {
		return nil, false
	}
	h, ok := methods[method]
	return h, ok
}

func (c *RPCManager) lookupStreamMethod(service, method string) (StreamMethodHandler, bool) {
	c.lock.RLock()
	defer c.lock.RUnlock()
	methods, ok := c.streamMethods[service]
	if !ok {
		return nil, false
	}
	h, ok := methods[method]
	return h, ok
}

// HandleService は protobuf 経路の RPC dispatcher。trsf-level magic
// (consts.StreamMagicRPCS) は呼出側で trsf.DecodeMagic で消費済の前提。
// frame.bgn の RPCStreamHeader + RPCMessage を読み、登録済 MethodHandler を
// 呼んで RPCResponseMessage を書き返す。エラー時は status を非 ok に設定し
// body を UTF-8 エラーメッセージに置き換える。
//
// 読み込みには受け手の上限がある: 申告された長さは frame.bgn の MAX_NAME_LEN /
// MAX_BODY_LEN を超えれば読む前に resource_exhausted で打ち切り、header は
// HeaderTimeout、header と request body は合わせて RequestTimeout のうちに届かな
// ければ deadline_exceeded で打ち切る (どちらも handler は呼ばない)。期限は読み込み
// だけのもので、handler には stream の ctx をそのまま渡す。
func (c *RPCManager) HandleService(ctx context.Context, logger *slog.Logger, conn trsf.BidirectionalStream) {
	defer conn.CloseBoth()
	reqCtx, cancelReq := context.WithTimeout(ctx, c.requestTimeout())
	defer cancelReq()
	hdrCtx, cancelHdr := context.WithTimeout(reqCtx, c.headerTimeout())
	var hdr wire.RPCStreamHeader
	err := hdr.Read(&withContextReader{c: hdrCtx, r: conn})
	cancelHdr()
	if err != nil {
		status, err := readFailure(ctx, hdrCtx, checkHeaderLimits(&hdr), err, wire.RPCStatus_Internal)
		logRequestRefused(logger, status, "Failed to read RPC stream header", "error", err)
		writeRPCError(ctx, logger, conn, status, "failed to read stream header: "+err.Error())
		return
	}
	service := string(hdr.Service)
	method := string(hdr.Method)
	logger.Debug("invoking rpc", "service", service, "method", method)
	var reqMsg wire.RPCMessage
	err = reqMsg.Read(&withContextReader{c: reqCtx, r: conn})
	cancelReq()
	if err != nil {
		var limitErr error
		if reqMsg.BodyLen.Value > wire.MAX_BODY_LEN {
			limitErr = errBodyTooLarge("request", reqMsg.BodyLen.Value)
		}
		status, err := readFailure(ctx, reqCtx, limitErr, err, wire.RPCStatus_InvalidArgument)
		logRequestRefused(logger, status, "Failed to read RPC request message", "error", err, "service", service, "method", method)
		writeRPCError(ctx, logger, conn, status, "failed to read request: "+err.Error())
		return
	}
	if handler, ok := c.lookupMethod(service, method); ok {
		respBody, err := handler(ctx, reqMsg.Body)
		if err != nil {
			logger.Error("RPC handler error", "service", service, "method", method, "error", err)
			writeRPCError(ctx, logger, conn, wire.RPCStatus_Unknown, err.Error())
			return
		}
		if n := uint64(len(respBody)); n > wire.MAX_BODY_LEN {
			err := errBodyTooLarge("response", n)
			logger.Error("RPC response over the frame limit", "service", service, "method", method, "error", err)
			writeRPCError(ctx, logger, conn, wire.RPCStatus_ResourceExhausted, err.Error())
			return
		}
		respMsg := wire.RPCResponseMessage{
			Status: wire.RPCStatus_Ok,
			Body:   respBody,
		}
		respMsg.BodyLen.Value = uint64(len(respBody))
		buf, err := respMsg.Append(nil)
		if err != nil {
			logger.Error("Failed to encode RPC response", "service", service, "method", method, "error", err)
			writeRPCError(ctx, logger, conn, wire.RPCStatus_Internal, "failed to encode response: "+err.Error())
			return
		}
		if err := conn.AppendDataContext(ctx, false, buf); err != nil {
			logger.Error("Failed to write RPC response", "service", service, "method", method, "error", err)
		}
		logger.Debug("rpc done", "service", service, "method", method)
		return
	}
	if streamHandler, ok := c.lookupStreamMethod(service, method); ok {
		c.handleStream(ctx, logger, conn, service, method, reqMsg.Body, streamHandler)
		return
	}
	logger.Error("Unknown RPC method", "service", service, "method", method)
	writeRPCError(ctx, logger, conn, wire.RPCStatus_Unimplemented, "unknown method "+service+"."+method)
}

// handleStream は server-streaming method を捌く。handler に渡す send は 1 件ごと
// に RPCResponseMessage{Ok} を書き出し、handler が nil を返せば末尾に
// RPCResponseMessage{StreamEnd} を書いて正常終端する。途中 send 失敗・handler
// error はそれぞれ error status frame で終端する。
func (c *RPCManager) handleStream(ctx context.Context, logger *slog.Logger, conn trsf.BidirectionalStream, service, method string, reqBody []byte, handler StreamMethodHandler) {
	send := func(respBody []byte) error {
		if n := uint64(len(respBody)); n > wire.MAX_BODY_LEN {
			return errBodyTooLarge("response", n)
		}
		respMsg := wire.RPCResponseMessage{
			Status: wire.RPCStatus_Ok,
			Body:   respBody,
		}
		respMsg.BodyLen.Value = uint64(len(respBody))
		buf, err := respMsg.Append(nil)
		if err != nil {
			return err
		}
		return conn.AppendDataContext(ctx, false, buf)
	}
	if err := handler(ctx, reqBody, send); err != nil {
		logger.Error("RPC stream handler error", "service", service, "method", method, "error", err)
		writeRPCError(ctx, logger, conn, wire.RPCStatus_Unknown, err.Error())
		return
	}
	endMsg := wire.RPCResponseMessage{Status: wire.RPCStatus_StreamEnd}
	buf, err := endMsg.Append(nil)
	if err != nil {
		logger.Error("Failed to encode RPC stream_end", "service", service, "method", method, "error", err)
		return
	}
	if err := conn.AppendDataContext(ctx, false, buf); err != nil {
		logger.Error("Failed to write RPC stream_end", "service", service, "method", method, "error", err)
	}
	logger.Debug("rpc stream done", "service", service, "method", method)
}

// logRequestRefused logs a request HandleService did not read to the end. A limit
// or a deadline is the caller's doing (a peer that may be compromised, or a client
// misconfigured), so it is a Warn naming what was refused; the logger the caller of
// HandleService passed carries who sent it.
func logRequestRefused(logger *slog.Logger, status wire.RPCStatus, msg string, args ...any) {
	switch status {
	case wire.RPCStatus_ResourceExhausted, wire.RPCStatus_DeadlineExceeded:
		logger.Warn(msg, append(args, "status", status.String())...)
	default:
		logger.Error(msg, args...)
	}
}

// writeRPCError は status 非 ok の RPCResponseMessage を書き出す。書き出し
// 自体が失敗した場合はログのみ (もう送信経路が壊れている)。
func writeRPCError(ctx context.Context, logger *slog.Logger, conn trsf.BidirectionalStream, status wire.RPCStatus, msg string) {
	respMsg := wire.RPCResponseMessage{
		Status: status,
		Body:   []byte(msg),
	}
	respMsg.BodyLen.Value = uint64(len(msg))
	buf, err := respMsg.Append(nil)
	if err != nil {
		logger.Error("Failed to encode RPC error response", "status", status.String(), "error", err)
		return
	}
	if err := conn.AppendDataContext(ctx, false, buf); err != nil {
		logger.Error("Failed to write RPC error response", "status", status.String(), "error", err)
	}
}
