# Community capacity failure and buffer retest — 2026-12-03 UTC

Evidence rechecked 2026-12-04. Original systemd unit ovpn-go-capacity-20261202 failed its post-run assertion (exit 1); 500/6h, 1000/24h and 128/72h were not started. The short retest unit completed its runner, not all gates.

| Run | Windows | Gate | Sent | Matched | Matched % | Unmatched | Sent PPS | CPU % (one core) | Peak sampled RSS B | Heap B | FD | Goroutines | Sum recent rekeys | Late |
|---|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 256/4h | 240/240 | FAIL | 390229000 | 375744840 | 96.2883 | 14484160 | 26678 | 141.99 | 151740416 | 134999864 | 265 | 2567 | 64972 | 0 |
| 256/10m | 10/10 | PASS short | 19856908 | 19841187 | 99.9208 | 15721 | 32596 | 160.71 | 130539520 | 110300240 | 265 | 2562 | 2639 | 0 |
| 500/10m | 10/10 | PASS short | 21900700 | 21869249 | 99.8564 | 31451 | 35953 | 174.93 | 240037888 | 214703248 | 509 | 5002 | 5325 | 0 |
| 1000/10m | 9/10 | FAIL timeout 124 | 19346997 | 18468082 | 95.4571 | 878915 | 35281 | 181.27 | 728035328 | 536727528 | 1009 | 10608 | 8877 | 24113 |

All recorded windows report zero client queue drops, kernel UDP errors, silent and failed tunnels. Rekey sums are not independently deduplicated. Unmatched is not proven packet loss. Cleanup for original 256 and short 256/500: FD 9 to 6, goroutines 2 to 2; post-cleanup heap bytes 10478096/10449912/20166664 and RSS bytes 154099712/135401472/250114048 respectively. No cleanup record for 1000. No leak-freedom claim.

Peer receive-buffer errors increased 14178770 during original run, versus 0/0/153183 during short stages (historical peer telemetry, as reported in PR #210). Global counters cannot attribute individual losses. Both hosts have two vCPUs. Peer effective OpenVPN and echo socket buffers increased from 212992 to 8388608 bytes; client defaults 1 MiB and maxima 8 MiB, restored after retest. Warmup changed from 60s to zero. Short run started 22:14:58 UTC and ended 22:48:43; 1000 stage hit 12-minute cap including authentication.

Source provenance: lab base fe4100c469ca1e1bda4de6ff4e4146100a30139e with modified native and untracked external harness. Recorded external SHA256 dc30d487e7b2d54278cfd2adbf2d8df551eec5e25ff30667a81beee35a8d2d07 differs from PR head e704edd6c3ee24f402c63a572f750b2ac3bd5e1e external A45B14EDFB9296EF3144F2D4C8D42DCFACD8E98D57AFC61BA4426A7867FDE450; native SHA256 99cdba2ca4f82a44ac47d7b86fd78f2ad3ec3457073e567271af68e068b5abd7 matches. Do not claim exact PR qualification.

Raw evidence retained on lab hosts: /var/tmp/ovpn-go-capacity-20261202-256.jsonl and cleanup, /var/tmp/ovpn-buffer-20261204/ and peer /var/tmp/ovpn-go-community-peer-monitor-20261129.jsonl. Related #119 #120 #209 #115 #212 #213 #214 #215. No long run restarted under the user's latest time limit. Beta capacity qualification remains blocked by incomplete long gates, harness provenance mismatch, 1000-session failure and unresolved loss attribution.
