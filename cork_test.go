// SPDX-FileCopyrightText: 2023 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/transport/v5/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Messages written while corked wait for Uncork, then share one packet and arrive as separate messages.
func TestCorkBundlesMessages(t *testing.T) {
	lim := test.TimeOut(5 * time.Second)
	defer lim.Stop()

	br := test.NewBridge()
	a0, a1, err := createNewAssociationPair(br, ackModeNormal, 0)
	require.NoError(t, err)
	defer closeAssociationPair(br, a0, a1)
	s0, s1, err := establishSessionPair(br, a0, a1, 1)
	require.NoError(t, err)

	var dataPackets atomic.Int32
	br.Filter(0, func(raw []byte) bool {
		p := &packet{}
		if p.unmarshal(true, raw) == nil {
			for _, c := range p.chunks {
				if _, ok := c.(*chunkPayloadData); ok {
					dataPackets.Add(1)

					break
				}
			}
		}

		return true
	})

	msgs := []string{"a", "bb", "ccc"}
	a0.Cork()
	for _, msg := range msgs {
		_, err = s0.WriteSCTP([]byte(msg), PayloadTypeWebRTCBinary)
		require.NoError(t, err)
	}
	time.Sleep(20 * time.Millisecond)
	assert.Zero(t, br.Len(0), "corked DATA was sent")

	a0.Uncork()
	flushBuffers(br, a0, a1)
	assert.Equal(t, int32(1), dataPackets.Load())

	buf := make([]byte, 16)
	for _, msg := range msgs {
		n, _, err := s1.ReadSCTP(buf)
		require.NoError(t, err)
		assert.Equal(t, msg, string(buf[:n]))
	}
}

// With blocking writes, a second write while corked must not wait forever for the first to drain.
func TestCorkBlockWriteKeepsDraining(t *testing.T) {
	checkGoroutineLeaks(t)

	conn1, conn2 := createUDPConnPair()
	a1, a2, err := createAssociationPairWithConfig(conn1, conn2, Config{BlockWrite: true})
	require.NoError(t, err)
	defer noErrorClose(t, a2.Close)
	defer noErrorClose(t, a1.Close)

	s1, err := a1.OpenStream(1, PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	defer noErrorClose(t, s1.Close)

	a1.Cork()
	require.NoError(t, s1.SetWriteDeadline(time.Now().Add(time.Second)))
	for _, msg := range []string{"a", "bb"} {
		_, err = s1.WriteSCTP([]byte(msg), PayloadTypeWebRTCBinary)
		require.NoError(t, err)
	}
	a1.Uncork()
}

// A cork holds less than a full packet: once a packet's worth is waiting, it is sent.
func TestCorkSendsFullPackets(t *testing.T) {
	lim := test.TimeOut(5 * time.Second)
	defer lim.Stop()

	br := test.NewBridge()
	a0, a1, err := createNewAssociationPair(br, ackModeNormal, 0)
	require.NoError(t, err)
	defer closeAssociationPair(br, a0, a1)
	s0, _, err := establishSessionPair(br, a0, a1, 1)
	require.NoError(t, err)

	a0.Cork()
	defer a0.Uncork()
	_, err = s0.WriteSCTP(make([]byte, 100), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	time.Sleep(20 * time.Millisecond)
	assert.Zero(t, br.Len(0), "a partial packet was sent")

	_, err = s0.WriteSCTP(make([]byte, a0.maxPayloadSize), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return br.Len(0) > 0 }, time.Second, 5*time.Millisecond)
}

// Chunk headers count toward the cork's packet: a burst of tiny messages is sent once it fills one.
func TestCorkCountsChunkHeaders(t *testing.T) {
	lim := test.TimeOut(5 * time.Second)
	defer lim.Stop()

	br := test.NewBridge()
	a0, a1, err := createNewAssociationPair(br, ackModeNormal, 0)
	require.NoError(t, err)
	defer closeAssociationPair(br, a0, a1)
	s0, _, err := establishSessionPair(br, a0, a1, 1)
	require.NoError(t, err)

	a0.Cork()
	defer a0.Uncork()
	for range 120 {
		_, err = s0.WriteSCTP([]byte{1}, PayloadTypeWebRTCBinary)
		require.NoError(t, err)
	}
	require.Eventually(t, func() bool { return br.Len(0) > 0 }, time.Second, 5*time.Millisecond)
}

// A packet that no further chunk can join is sent at once, even below the MTU.
func TestCorkSendsPacketWithNoRoomLeft(t *testing.T) {
	lim := test.TimeOut(5 * time.Second)
	defer lim.Stop()

	br := test.NewBridge()
	a0, a1, err := createNewAssociationPair(br, ackModeNormal, 0)
	require.NoError(t, err)
	defer closeAssociationPair(br, a0, a1)
	s0, _, err := establishSessionPair(br, a0, a1, 1)
	require.NoError(t, err)

	a0.Cork()
	defer a0.Uncork()
	_, err = s0.WriteSCTP(make([]byte, a0.maxPayloadSize-1), PayloadTypeWebRTCBinary)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return br.Len(0) > 0 }, time.Second, 5*time.Millisecond)
}
