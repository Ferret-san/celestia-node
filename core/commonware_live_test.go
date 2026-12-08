package core

// Live checks against a Commonware (abci-simplex) devnet with celestia-app:
//   CW_CORE=127.0.0.1:9090 CW_LIGHT=127.0.0.1:9098 go test ./core -run TestCommonware -v -count=1
// With CW_FIXTURES=<file>, the fetched headers are also written there (for offline tests in
// header/commonware).

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/celestiaorg/celestia-app/v11/pkg/da"

	"github.com/celestiaorg/celestia-node/header"
	"github.com/celestiaorg/celestia-node/header/commonware"
)

func commonwareHeaders(t *testing.T, ctx context.Context, f *BlockFetcher, client *CommonwareLightClient,
	from, to int64,
) []*header.ExtendedHeader {
	construct := CommonwareConstructFn(client, header.MakeExtendedHeader)
	var out []*header.ExtendedHeader
	for h := from; h <= to; h++ {
		b, err := f.GetSignedBlock(ctx, h)
		require.NoError(t, err, "height %d", h)
		eds, err := da.ConstructEDS(b.Data.Txs.ToSliceOfBytes(), b.Header.Version.App, -1)
		require.NoError(t, err)
		eh, err := construct(b.Header, b.Commit, b.ValidatorSet, eds)
		require.NoError(t, err, "height %d", h)
		// Round trip through the wire format.
		raw, err := eh.MarshalBinary()
		require.NoError(t, err)
		var back header.ExtendedHeader
		require.NoError(t, back.UnmarshalBinary(raw))
		require.Equal(t, eh.CommonwareProof, back.CommonwareProof)
		require.NoError(t, back.Validate())
		out = append(out, &back)
	}
	return out
}

func TestCommonwareLive(t *testing.T) {
	core, light := os.Getenv("CW_CORE"), os.Getenv("CW_LIGHT")
	if core == "" || light == "" {
		t.Skip("CW_CORE / CW_LIGHT not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn, err := grpc.NewClient(core, grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	f := NewBlockFetcher(conn)
	client, err := NewCommonwareLightClient(light)
	require.NoError(t, err)

	sub, err := f.SubscribeNewBlockEvent(ctx)
	require.NoError(t, err)
	tip := (<-sub).Height
	require.Greater(t, tip, int64(45), "need at least two epoch boundaries (epoch length 20)")
	hs := commonwareHeaders(t, ctx, f, client, 1, tip)
	t.Logf("validated %d headers with Commonware proofs", len(hs))

	// Adjacent verification along the whole chain, including epoch transitions.
	epochs := map[uint64]bool{}
	for i := 1; i < len(hs); i++ {
		require.NoError(t, hs[i-1].Verify(hs[i]), "verify %d -> %d", hs[i-1].Height(), hs[i].Height())
		p, err := commonware.ParseProof(hs[i].CommonwareProof)
		require.NoError(t, err)
		if p.Header.Transition != nil {
			epochs[p.Epoch] = true
		}
	}
	t.Logf("adjacent verification 1..%d ok, crossed transitions into epochs %v", tip, epochs)
	require.NotEmpty(t, epochs)

	// App hashes: every attestation certifies the AppHash of the header after the attested height.
	byHeight := map[int64]*header.ExtendedHeader{}
	for _, eh := range hs {
		byHeight[int64(eh.Height())] = eh
	}
	certified, parentAttested := map[int64]bool{}, 0
	for _, eh := range hs {
		k, _, ok := eh.CommonwareAppHash()
		if !ok {
			continue
		}
		if k == int64(eh.Height())-1 {
			parentAttested++
		}
		if target := byHeight[k+1]; target != nil {
			require.NoError(t, header.VerifyCommonwareAppHash(target, eh), "attester %d", eh.Height())
			certified[k+1] = true
		}
	}
	require.NotEmpty(t, certified)
	t.Logf("app hashes certified for %d of %d headers (%d blocks attest their parent)",
		len(certified), len(hs), parentAttested)
	var appHashTamper *header.ExtendedHeader
	for _, eh := range hs {
		if k, _, ok := eh.CommonwareAppHash(); ok && k == int64(eh.Height())-1 {
			appHashTamper = eh
			break
		}
	}

	// Skipping verification (same validators across epochs here: > 1/3 trusted power signs).
	require.NoError(t, hs[0].Verify(hs[len(hs)-1]))

	// Tampering is rejected.
	tamper := func(name string, mut func(eh *header.ExtendedHeader)) {
		raw, err := hs[len(hs)/2].MarshalBinary()
		require.NoError(t, err)
		var eh header.ExtendedHeader
		require.NoError(t, eh.UnmarshalBinary(raw))
		mut(&eh)
		require.Error(t, eh.Validate(), name)
		t.Logf("rejected: %s", name)
	}
	tamper("data hash", func(eh *header.ExtendedHeader) { eh.DataHash = bytes.Repeat([]byte{1}, 32) })
	tamper("time", func(eh *header.ExtendedHeader) { eh.RawHeader.Time = eh.RawHeader.Time.Add(time.Second) })
	tamper("parent", func(eh *header.ExtendedHeader) { eh.LastBlockID.Hash = bytes.Repeat([]byte{2}, 32) })
	tamper("signature", func(eh *header.ExtendedHeader) {
		for i := range eh.Commit.Signatures {
			if len(eh.Commit.Signatures[i].Signature) > 0 {
				eh.Commit.Signatures[i].Signature[0] ^= 1
				return
			}
		}
	})
	tamper("dropped signatures", func(eh *header.ExtendedHeader) {
		eh.Commit.Signatures = eh.Commit.Signatures[:1]
	})
	tamper("proof view", func(eh *header.ExtendedHeader) {
		p := bytes.Clone(eh.CommonwareProof)
		binary.BigEndian.PutUint64(p[17:25], binary.BigEndian.Uint64(p[17:25])+1)
		eh.CommonwareProof = p
	})
	tamper("proof header byte", func(eh *header.ExtendedHeader) {
		p := bytes.Clone(eh.CommonwareProof)
		p[len(p)-1] ^= 1
		eh.CommonwareProof = p
	})
	if appHashTamper != nil {
		raw, err := appHashTamper.MarshalBinary()
		require.NoError(t, err)
		var eh header.ExtendedHeader
		require.NoError(t, eh.UnmarshalBinary(raw))
		eh.AppHash = bytes.Repeat([]byte{3}, 32)
		require.Error(t, eh.Validate(), "app hash of a block attesting its parent")
		t.Logf("rejected: app hash (height %d)", eh.Height())
	}
	tamper("height", func(eh *header.ExtendedHeader) {
		eh.RawHeader.Height++
		eh.Commit.Height++
	})

	// A header doesn't verify itself.
	require.Error(t, hs[5].Verify(hs[5]))

	if path := os.Getenv("CW_FIXTURES"); path != "" {
		var buf bytes.Buffer
		for _, eh := range hs {
			raw, err := eh.MarshalBinary()
			require.NoError(t, err)
			buf.Write(binary.AppendUvarint(nil, uint64(len(raw))))
			buf.Write(raw)
		}
		require.NoError(t, os.WriteFile(path, buf.Bytes(), 0o644))
		t.Logf("wrote %d headers to %s", len(hs), path)
	}
}
