// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package sctp

import "sync/atomic"

// Totals counts SCTP packets and chunks across every association in the process.
type Totals struct {
	PacketsSent             uint64
	PacketsSentWithNewData  uint64 // packets carrying at least one first-time DATA chunk
	PacketsReceived         uint64
	DataChunksSent          uint64 // first transmissions only
	DataChunksRetransmitted uint64
	DataChunksReceived      uint64
	SACKsSent               uint64
	SACKsReceived           uint64
}

var processTotals struct { // nolint:gochecknoglobals
	packetsSent, packetsSentWithNewData, packetsReceived        atomic.Uint64
	dataChunksSent, dataChunksRetransmitted, dataChunksReceived atomic.Uint64
	sacksSent, sacksReceived                                    atomic.Uint64
}

// ProcessTotals returns the counts since the process started.
func ProcessTotals() Totals {
	t := &processTotals

	return Totals{
		PacketsSent:             t.packetsSent.Load(),
		PacketsSentWithNewData:  t.packetsSentWithNewData.Load(),
		PacketsReceived:         t.packetsReceived.Load(),
		DataChunksSent:          t.dataChunksSent.Load(),
		DataChunksRetransmitted: t.dataChunksRetransmitted.Load(),
		DataChunksReceived:      t.dataChunksReceived.Load(),
		SACKsSent:               t.sacksSent.Load(),
		SACKsReceived:           t.sacksReceived.Load(),
	}
}

// countSent counts an outbound packet as it is marshaled.
func countSent(p *packet) {
	var newData, rtx, sacks uint64
	for _, c := range p.chunks {
		switch c := c.(type) {
		case *chunkPayloadData:
			if c.nSent > 1 {
				rtx++
			} else {
				newData++
			}
		case *chunkSelectiveAck:
			sacks++
		}
	}
	t := &processTotals
	t.packetsSent.Add(1)
	if newData > 0 {
		t.packetsSentWithNewData.Add(1)
		t.dataChunksSent.Add(newData)
	}
	if rtx > 0 {
		t.dataChunksRetransmitted.Add(rtx)
	}
	if sacks > 0 {
		t.sacksSent.Add(sacks)
	}
}

// countReceived counts a parsed, validated inbound packet.
func countReceived(p *packet) {
	var data, sacks uint64
	for _, c := range p.chunks {
		switch c.(type) {
		case *chunkPayloadData:
			data++
		case *chunkSelectiveAck:
			sacks++
		}
	}
	t := &processTotals
	t.packetsReceived.Add(1)
	if data > 0 {
		t.dataChunksReceived.Add(data)
	}
	if sacks > 0 {
		t.sacksReceived.Add(sacks)
	}
}
