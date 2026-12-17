package containerfacts

import "testing"

func TestObservationsPreserveKernelFacts(t *testing.T) {
	status := []byte("NoNewPrivs:\t1\nCapEff:\t0000000000003400\n")
	mounts := []byte("36 25 0:32 / / ro,relatime - overlay overlay ro\n1 0 0:1 / /data\\040set rw - tmpfs tmpfs rw\n")
	facts := Parse(65532, 65532, status, mounts, []byte("0 0 4294967295\n"), true)
	if facts.UID != 65532 || facts.GID != 65532 || !facts.NoNewPrivileges || !facts.CapabilitiesKnown || facts.EffectiveCapabilities != 0x3400 ||
		!facts.Mounts.Has("/", "ro", "overlay") || !facts.Mounts.Has("/data set", "rw", "tmpfs") || !facts.TUNDevice || facts.UserNamespace != "initial" {
		t.Fatalf("lost kernel observations: %+v", facts)
	}
}

func TestPartialObservationDoesNotClaimCapabilities(t *testing.T) {
	facts := Parse(0, 0, []byte("CapEff:\tnot-hex\n"), nil, []byte("0 1000 65536\n"), false)
	if facts.CapabilitiesKnown || facts.NoNewPrivileges || facts.Mounts.Has("/", "ro", "") || facts.UserNamespace != "remapped" {
		t.Fatalf("unexpected facts for partial evidence: %+v", facts)
	}
	if absent := Parse(0, 0, nil, nil, nil, false); absent.UserNamespace != "unknown" {
		t.Fatalf("absent uid_map attested a user namespace: %+v", absent)
	}
}
