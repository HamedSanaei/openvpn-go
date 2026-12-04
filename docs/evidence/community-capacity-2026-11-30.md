# Capacity campaign 2026-11-30
All three stages passed Go and preliminary gates; systemd success, elapsed 3h36m23s, service peak 91.7M. Community 2.7.0 UDP, two 2-vCPU lab hosts, mixed workload, 60s rekey.
| Sessions | Windows | Sent | Matched | Unmatched | RSS peak bytes | Heap peak bytes | CPU seconds | Measured seconds |
|---|---|---|---|---|---|---|---|---|
|16|30|4446260|4443078|3182|20316160|7917456|439.079763|1823.428173|
|64|60|35702980|35672013|30967|43520000|29634824|2593.424209|3648.660149|
|128|120|134307684|133586841|720843|75165696|59957240|8214.903081|7305.817448|
All stages: zero late responses, queue drops, failed/silent tunnels and reported UDP errors (gate). Goroutines 162/642/1282 and FDs 25/73/137 stable; cleanup 2 goroutines and 6 FDs each. Unmatched is not proven packet loss. Higher unmatched ratio at 128 requires investigation. Direct independent sessions do not qualify manager admission (#115). Exact lab harness differs from PR checkout; preserve provenance caveat. Keep #119/#120/#209 open for remaining acceptance criteria; release notes may describe measured lab results without production certification.

