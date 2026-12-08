package core

// Live test against an abci-multimmit celestia devnet (ENGINE=multimmit APP=celestia):
//
//	CW_MM_CORE=127.0.0.1:9090 CW_MM_LIGHT=127.0.0.1:9098 go test ./core -run TestMultimmitLive -v -count=1

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/celestiaorg/celestia-node/header"
	"github.com/celestiaorg/celestia-node/header/commonware"
)

func TestMultimmitLive(t *testing.T) {
	core, light := os.Getenv("CW_MM_CORE"), os.Getenv("CW_MM_LIGHT")
	if core == "" || light == "" {
		t.Skip("CW_MM_CORE / CW_MM_LIGHT not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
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
	t.Logf("validated %d Multimmit headers (data root, app hash, time, parent attested)", len(hs))

	epochs := map[uint64]int{}
	walk := 0
	for _, eh := range hs {
		p, err := commonware.ParseMultimmitProof(eh.CommonwareProof)
		require.NoError(t, err)
		epochs[p.Epoch]++
		walk = max(walk, len(p.Headers))
	}
	t.Logf("L-QC epochs %v; longest header chain %d", epochs, walk)

	for i := 1; i < len(hs); i++ {
		err := hs[i-1].Verify(hs[i])
		if err != nil {
			// Crossing an epoch can soft-fail when the committee changed by 2/3; not on this devnet.
			t.Fatalf("verify %d -> %d: %v", hs[i-1].Height(), hs[i].Height(), err)
		}
	}
	t.Logf("adjacent verification 1..%d ok", tip)
	require.NoError(t, hs[0].Verify(hs[len(hs)-1]), "skipping verification 1 -> %d", tip)

	// Tampering.
	target := hs[len(hs)/2]
	raw, err := target.MarshalBinary()
	require.NoError(t, err)
	fresh := func() *header.ExtendedHeader {
		var eh header.ExtendedHeader
		require.NoError(t, eh.UnmarshalBinary(raw))
		return &eh
	}
	reject := func(name string, mutate func(eh *header.ExtendedHeader)) {
		eh := fresh()
		mutate(eh)
		require.Error(t, eh.Validate(), name)
		t.Logf("rejected: %s", name)
	}
	p, err := commonware.ParseMultimmitProof(target.CommonwareProof)
	require.NoError(t, err)
	reject("data hash", func(eh *header.ExtendedHeader) { eh.DataHash = bytes.Repeat([]byte{1}, 32) })
	reject("app hash", func(eh *header.ExtendedHeader) { eh.AppHash = bytes.Repeat([]byte{2}, 32) })
	reject("time", func(eh *header.ExtendedHeader) { eh.RawHeader.Time = eh.RawHeader.Time.Add(time.Second) })
	reject("height", func(eh *header.ExtendedHeader) { eh.RawHeader.Height++ })
	reject("parent", func(eh *header.ExtendedHeader) { eh.LastBlockID.Hash = bytes.Repeat([]byte{3}, 32) })
	flip := func(name string, at int) {
		reject(name, func(eh *header.ExtendedHeader) { eh.CommonwareProof[at] ^= 1 })
	}
	// Offsets into the proof: kind, version, epoch, view, chain, k, namespace...
	flip("proof view", 2+8+7)
	flip("proof k", 2+8+8+4+3)
	nsEnd := 2 + 8 + 8 + 4 + 4 + 4 + len(p.VoteNamespace)
	flip("vote namespace", nsEnd-1)
	flip("leader block byte", nsEnd+4+len(p.LeaderBytes)-1)
	firstVote := nsEnd + 4 + len(p.LeaderBytes) + 4
	flip("vote signature", firstVote+32+4+len(p.Votes[0].Body)+5)
	flip("vote body", firstVote+32+4+3)
	flip("light body (attestation)", len(target.CommonwareProof)-1-4-10)
	reject("too few votes", func(eh *header.ExtendedHeader) {
		q, _ := commonware.ParseMultimmitProof(eh.CommonwareProof)
		eh.CommonwareProof = dropVotes(t, eh.CommonwareProof, q, len(q.Votes)-commonware.MultimmitQuorum(eh.ValidatorSet.Size())+1)
	})
}

// dropVotes re-encodes a proof without its last `drop` votes.
func dropVotes(t *testing.T, proof []byte, p *commonware.MultimmitProof, drop int) []byte {
	nsEnd := 2 + 8 + 8 + 4 + 4 + 4 + len(p.VoteNamespace)
	countAt := nsEnd + 4 + len(p.LeaderBytes)
	keep := len(p.Votes) - drop
	at := countAt + 4
	for i := 0; i < keep; i++ {
		at += 32 + 4 + len(p.Votes[i].Body) + 64
	}
	end := countAt + 4
	for i := range p.Votes {
		end += 32 + 4 + len(p.Votes[i].Body) + 64
	}
	out := append([]byte{}, proof[:countAt]...)
	out = append(out, byte(keep>>24), byte(keep>>16), byte(keep>>8), byte(keep))
	out = append(out, proof[countAt+4:at]...)
	out = append(out, proof[end:]...)
	require.NotEqual(t, len(proof), len(out))
	return out
}
