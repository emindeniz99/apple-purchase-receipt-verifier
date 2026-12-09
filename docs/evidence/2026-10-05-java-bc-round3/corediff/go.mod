// Dependencies moved to current releases on 2026-12-09 (owner); docs/evidence/2026-12-09-spike-dependency-move.md lists the versions the spike measured.
module corediff

go 1.26.0

require github.com/emindeniz99/apple-purchase-receipt-verifier/go v0.0.0

require (
	github.com/tetratelabs/wazero v1.12.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/emindeniz99/apple-purchase-receipt-verifier/go => ../../../../go
