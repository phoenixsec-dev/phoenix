package looker

// What Go's syscall package does not have for this processor.
const (
	sysStatx   = 291
	sysSeccomp = 277
	auditArch  = 0xc00000b7 // AUDIT_ARCH_AARCH64
)

// extraCalls are allowed on this processor only: what Go uses here and other
// processors do not have.
var extraCalls = []uintptr{278 /* getrandom */, 293 /* rseq */, 79 /* newfstatat */}
