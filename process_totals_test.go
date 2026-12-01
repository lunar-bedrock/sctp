// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"testing"
	"time"

	"github.com/pion/transport/v5/test"
	"github.com/stretchr/testify/assert"
)

func totalsDelta(before, after Totals) Totals {
	return Totals{
		PacketsSent:             after.PacketsSent - before.PacketsSent,
		PacketsSentWithNewData:  after.PacketsSentWithNewData - before.PacketsSentWithNewData,
		PacketsReceived:         after.PacketsReceived - before.PacketsReceived,
		DataChunksSent:          after.DataChunksSent - before.DataChunksSent,
		DataChunksRetransmitted: after.DataChunksRetransmitted - before.DataChunksRetransmitted,
		DataChunksReceived:      after.DataChunksReceived - before.DataChunksReceived,
		SACKsSent:               after.SACKsSent - before.SACKsSent,
		SACKsReceived:           after.SACKsReceived - before.SACKsReceived,
	}
}

// One message over a lossless pair is one new DATA chunk each way of the count, acknowledged once.
func TestProcessTotalsCountAssociationTraffic(t *testing.T) {
	lim := test.TimeOut(10 * time.Second)
	defer lim.Stop()

	br := test.NewBridge()
	a0, a1, err := createNewAssociationPair(br, ackModeNoDelay, 0)
	assert.NoError(t, err)
	s0, s1, err := establishSessionPair(br, a0, a1, 1)
	assert.NoError(t, err)

	before := ProcessTotals()
	_, err = s0.WriteSCTP([]byte("ABC"), PayloadTypeWebRTCBinary)
	assert.NoError(t, err)
	flushBuffers(br, a0, a1)
	buf := make([]byte, 8)
	_, _, err = s1.ReadSCTP(buf)
	assert.NoError(t, err)
	got := totalsDelta(before, ProcessTotals())

	assert.Equal(t, uint64(1), got.DataChunksSent)
	assert.Equal(t, uint64(1), got.DataChunksReceived)
	assert.Equal(t, uint64(1), got.PacketsSentWithNewData)
	assert.Equal(t, uint64(0), got.DataChunksRetransmitted)
	assert.Equal(t, uint64(1), got.SACKsSent)
	assert.Equal(t, got.SACKsSent, got.SACKsReceived)
	assert.Equal(t, uint64(2), got.PacketsSent)
	assert.Equal(t, got.PacketsSent, got.PacketsReceived)

	closeAssociationPair(br, a0, a1)
}

// A resent chunk counts as a retransmission, and a packet of only resends carries no new data.
func TestProcessTotalsCountRetransmission(t *testing.T) {
	before := ProcessTotals()
	countSent(&packet{chunks: []chunk{&chunkPayloadData{nSent: 2}, &chunkSelectiveAck{}}})
	got := totalsDelta(before, ProcessTotals())

	assert.Equal(t, Totals{PacketsSent: 1, DataChunksRetransmitted: 1, SACKsSent: 1}, got)
}

// The per-packet count must stay allocation-free and lock-free.
func BenchmarkCountSent(b *testing.B) {
	p := &packet{chunks: []chunk{&chunkPayloadData{nSent: 1}, &chunkSelectiveAck{}}}
	b.Run("serial", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			countSent(p)
		}
	})
	b.Run("parallel", func(b *testing.B) {
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				countSent(p)
			}
		})
	})
}

// The send path over loopback UDP, to compare with and without the counting.
func BenchmarkAssociationSend(b *testing.B) {
	a1, a2, err := createAssocs()
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = a1.Close(); _ = a2.Close() }()

	s1, err := a1.OpenStream(1, PayloadTypeWebRTCBinary)
	if err != nil {
		b.Fatal(err)
	}
	msg := make([]byte, 256)
	// Open the stream on the peer before draining it.
	if _, err = s1.WriteSCTP(msg, PayloadTypeWebRTCBinary); err != nil {
		b.Fatal(err)
	}
	s2, err := a2.AcceptStream()
	if err != nil {
		b.Fatal(err)
	}
	received := make(chan struct{})
	go func() {
		defer close(received)
		buf := make([]byte, 1024)
		for i := 0; i <= b.N; i++ {
			if _, _, err := s2.ReadSCTP(buf); err != nil {
				return
			}
		}
	}()

	before := ProcessTotals()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := s1.WriteSCTP(msg, PayloadTypeWebRTCBinary); err != nil {
			b.Fatal(err)
		}
	}
	<-received
	b.StopTimer()
	got := totalsDelta(before, ProcessTotals())
	b.ReportMetric(float64(got.PacketsSent)/float64(b.N), "pkts/op")
}
