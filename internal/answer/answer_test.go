package answer

import (
	"net/netip"
	"strings"
	"testing"
)

const edgeKey = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="

const valid = `{"peerId": "00000000-0000-4000-8000-000000000001", "tunnelIp": "100.96.0.10",
 "edge": {"publicKey": "` + edgeKey + `", "publicAddress": "46.224.171.33", "listenPort": 47812,
          "dnsAddress": "100.96.0.1", "tunnelCidr": "100.96.0.0/24", "mtu": 1380,
          "domain": "wohlben.eu", "routedCidrs": ["10.231.0.0/20"], "somethingNew": true}}`

func TestTheServicesAnswerParses(t *testing.T) {
	got, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if got.PeerID != "00000000-0000-4000-8000-000000000001" || got.TunnelIP != "100.96.0.10" ||
		got.Edge.MTU != 1380 || got.Edge.Domain != "wohlben.eu" || got.Edge.ListenPort != 47812 ||
		len(got.Edge.RoutedCIDRs) != 1 {
		t.Fatalf("parsed %+v", got)
	}
	want := []netip.Prefix{netip.MustParsePrefix("100.96.0.0/24"), netip.MustParsePrefix("10.231.0.0/20")}
	if allowed := got.Allowed(); len(allowed) != 2 || allowed[0] != want[0] || allowed[1] != want[1] {
		t.Fatalf("allowed %v", allowed)
	}
}

func TestAnAnswerWithoutRoutedNetworksParses(t *testing.T) {
	text := strings.Replace(valid, `, "routedCidrs": ["10.231.0.0/20"]`, "", 1)
	got, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Allowed()) != 1 {
		t.Fatalf("allowed %v", got.Allowed())
	}
}

func TestAnUnusableAnswerNamesEveryProblem(t *testing.T) {
	cases := map[string][2]string{
		"not json":           {"{", "not JSON"},
		"no peer":            {`"peerId": "00000000-0000-4000-8000-000000000001"`, "no peerId"},
		"tunnel ip outside":  {`"tunnelIp": "100.96.0.10"`, "tunnelIp 100.96.1.10 is outside"},
		"dns not ipv4":       {`"dnsAddress": "100.96.0.1"`, "edge.dnsAddress"},
		"bad cidr":           {`"tunnelCidr": "100.96.0.0/24"`, "edge.tunnelCidr"},
		"bad key":            {edgeKey, "edge.public key"},
		"bad port":           {`"listenPort": 47812`, "edge.listenPort 0"},
		"bad mtu":            {`"mtu": 1380`, "edge.mtu 100"},
		"no domain":          {`"domain": "wohlben.eu"`, "no edge.domain"},
		"routed overlaps":    {`["10.231.0.0/20"]`, "overlaps the tunnel network"},
		"routed not network": {`["10.231.0.0/20"]`, "is not an IPv4 network"},
	}
	replacement := map[string]string{
		"no peer":            `"peerId": " "`,
		"tunnel ip outside":  `"tunnelIp": "100.96.1.10"`,
		"dns not ipv4":       `"dnsAddress": "fd00::1"`,
		"bad cidr":           `"tunnelCidr": "nope"`,
		"bad key":            "AAAA",
		"bad port":           `"listenPort": 0`,
		"bad mtu":            `"mtu": 100`,
		"no domain":          `"domain": "."`,
		"routed overlaps":    `["100.96.0.0/16"]`,
		"routed not network": `["10.231.0.1/20"]`,
	}
	for name, c := range cases {
		text := c[0]
		if r, ok := replacement[name]; ok {
			text = strings.Replace(valid, c[0], r, 1)
		}
		_, err := Parse([]byte(text))
		if err == nil || !strings.Contains(err.Error(), c[1]) {
			t.Errorf("%s: %v, want %q", name, err, c[1])
		}
	}
}
