package share

import (
	"net/netip"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestAutomaticPathDiscovery(t *testing.T) {
	t.Setenv("QURL_MPTCP_INTERFACES", "")
	names := configuredPathInterfaces()
	if len(names) != 1 || names[0] != "*" {
		t.Fatal(names)
	}
	t.Setenv("QURL_MPTCP_INTERFACES", "off")
	if configuredPathInterfaces() != nil {
		t.Fatal("operator override ignored")
	}
	t.Setenv("QURL_MPTCP_INTERFACES", "eth0")
	names = configuredPathInterfaces()
	if len(names) != 1 || names[0] != "eth0" {
		t.Fatal(names)
	}
}

func TestSubflowTargetsAdmittedPort(t *testing.T) {
	local := netip.MustParseAddr("192.0.2.5")
	target := netip.MustParseAddrPort("198.51.100.21:7002")
	data, err := subflowAttrs(100, local, 1, target)
	if err != nil {
		t.Fatal(err)
	}
	ad, err := netlink.NewAttributeDecoder(data)
	if err != nil {
		t.Fatal(err)
	}
	var token uint32
	var src, dst netip.Addr
	var port uint16
	var id byte
	for ad.Next() {
		switch key := ad.Type(); key {
		case pmToken:
			token = ad.Uint32()
		case pmLocal, pmRemote:
			ad.Nested(func(a *netlink.AttributeDecoder) error {
				for a.Next() {
					switch a.Type() {
					case addrFamily:
						if a.Uint16() != unix.AF_INET {
							t.Fatal("wrong family")
						}
					case addrID:
						id = a.Uint8()
					case addrIPv4:
						ip, _ := netip.AddrFromSlice(a.Bytes())
						if key == pmLocal {
							src = ip
						} else {
							dst = ip
						}
					case addrPort:
						port = a.Uint16()
					}
				}
				return a.Err()
			})
		}
	}
	if ad.Err() != nil || token != 100 || id != 1 || src != local || dst != target.Addr() || port != target.Port() {
		t.Fatalf("invalid path attributes %v", ad.Err())
	}
}
