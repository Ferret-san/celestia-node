package core

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/celestiaorg/rsmt2d"
	"github.com/cometbft/cometbft/types"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/celestiaorg/celestia-node/header"
)

// CommonwareLightClient fetches the per-height finality proofs of a chain finalized by Commonware
// simplex consensus (commonware-abci's `commonware.light.v1.LightAPI`), which light clients need
// to verify its headers (see header/commonware).
type CommonwareLightClient struct {
	conn *grpc.ClientConn
}

// NewCommonwareLightClient connects to a LightAPI endpoint (host:port, plaintext).
func NewCommonwareLightClient(addr string) (*CommonwareLightClient, error) {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	return &CommonwareLightClient{conn: conn}, nil
}

func (c *CommonwareLightClient) Close() error { return c.conn.Close() }

// rawCodec passes pre-encoded protobuf bytes through gRPC (the two LightAPI messages are tiny and
// encoded with protowire, so no generated code is needed).
type rawCodec struct{}

func (rawCodec) Marshal(v any) ([]byte, error) {
	b, ok := v.(*[]byte)
	if !ok {
		return nil, fmt.Errorf("rawCodec: unexpected %T", v)
	}
	return *b, nil
}

func (rawCodec) Unmarshal(data []byte, v any) error {
	b, ok := v.(*[]byte)
	if !ok {
		return fmt.Errorf("rawCodec: unexpected %T", v)
	}
	*b = append((*b)[:0], data...)
	return nil
}

func (rawCodec) Name() string { return "proto" }

// Proof returns the proof for an ABCI height.
func (c *CommonwareLightClient) Proof(ctx context.Context, height int64) ([]byte, error) {
	req := protowire.AppendTag(nil, 1, protowire.VarintType)
	req = protowire.AppendVarint(req, uint64(height))
	var resp []byte
	err := c.conn.Invoke(ctx, "/commonware.light.v1.LightAPI/Proof", &req, &resp, grpc.ForceCodec(rawCodec{}))
	if err != nil {
		return nil, err
	}
	var gotHeight int64
	var proof []byte
	for len(resp) > 0 {
		num, typ, n := protowire.ConsumeTag(resp)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		resp = resp[n:]
		switch {
		case num == 1 && typ == protowire.VarintType:
			v, n := protowire.ConsumeVarint(resp)
			if n < 0 {
				return nil, protowire.ParseError(n)
			}
			gotHeight, resp = int64(v), resp[n:]
		case num == 2 && typ == protowire.BytesType:
			v, n := protowire.ConsumeBytes(resp)
			if n < 0 {
				return nil, protowire.ParseError(n)
			}
			proof, resp = append([]byte(nil), v...), resp[n:]
		default:
			n := protowire.ConsumeFieldValue(num, typ, resp)
			if n < 0 {
				return nil, protowire.ParseError(n)
			}
			resp = resp[n:]
		}
	}
	if gotHeight != height || len(proof) == 0 {
		return nil, fmt.Errorf("commonware: no proof for height %d (got height %d)", height, gotHeight)
	}
	return proof, nil
}

// CommonwareConstructFn wraps a ConstructFn: the header gets the Commonware proof for its height and
// is validated with it before it is stored or broadcast.
func CommonwareConstructFn(client *CommonwareLightClient, construct header.ConstructFn) header.ConstructFn {
	return func(
		h *types.Header,
		comm *types.Commit,
		vals *types.ValidatorSet,
		eds *rsmt2d.ExtendedDataSquare,
	) (*header.ExtendedHeader, error) {
		eh, err := construct(h, comm, vals, eds)
		if err != nil {
			return nil, err
		}
		// The node announces a height once it has executed the block, by which time it has the
		// finalization; retry briefly anyway in case of a transient error.
		var proof []byte
		for attempt := 0; ; attempt++ {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			proof, err = client.Proof(ctx, h.Height)
			cancel()
			if err == nil || attempt == 10 {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		if err != nil {
			return nil, fmt.Errorf("fetching commonware proof for height %d: %w", h.Height, err)
		}
		eh.CommonwareProof = proof
		if err := eh.Validate(); err != nil {
			return nil, errors.Join(errors.New("commonware header failed validation"), err)
		}
		return eh, nil
	}
}
