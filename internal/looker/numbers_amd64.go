package looker

// What Go's syscall package does not have for this processor.
const (
	sysStatx   = 332
	sysSeccomp = 317
	auditArch  = 0xc000003e // AUDIT_ARCH_X86_64
)

// extraCalls are allowed on this processor only: what Go uses here and other
// processors do not have.
var extraCalls = []uintptr{158 /* arch_prctl */, 318 /* getrandom */, 334 /* rseq */, 262 /* newfstatat */, 232 /* epoll_wait */}
