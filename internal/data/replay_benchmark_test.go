package data

import (
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// Isolate the embedded replay state from keys, queues and transport costs.
// Each allocation holds the specified sessions' active and retiring windows.
func BenchmarkDataReplayStorage(b *testing.B) {
	for _, sessions := range []int{64, 1024, 4096} {
		b.Run(strconv.Itoa(sessions), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				windows := make([][2]replay, sessions)
				runtime.KeepAlive(windows)
			}
		})
	}
}

// Model one serial receive owner per session with many owners in parallel.
// Each iteration processes an advance, a reordered ID and a duplicate.
func BenchmarkDataReplayConcurrent(b *testing.B) {
	for _, size := range []int{4, 64} {
		b.Run(strconv.Itoa(size), func(b *testing.B) {
			const sessions = 4096
			p := ReplayPolicy{Packets: size}.resolved(true)
			now := time.Unix(100, 0)
			workers := runtime.GOMAXPROCS(0)
			windows := make([]replay, max(sessions, workers))
			var next atomic.Int64
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				// Give each worker disjoint windows. No channel is shared.
				first := int(next.Add(1) - 1)
				i := first
				for pb.Next() {
					r := &windows[i]
					id := r.high + 2
					if !r.admissible(id, p, now) {
						b.Error("rejected advance")
						return
					}
					r.commit(id, p, now)
					if !r.admissible(id-1, p, now) {
						b.Error("rejected gap")
						return
					}
					r.commit(id-1, p, now)
					if r.admissible(id-1, p, now) {
						b.Error("accepted duplicate")
						return
					}
					i += workers
					if i >= len(windows) {
						i = first
					}
				}
			})
		})
	}
}
