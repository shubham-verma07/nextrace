package agent

import (
	"net/netip"
	"testing"

	"nextrace/agent/internal/model"
)

func sum(cats []model.CatSample, dir int, skipLocal bool) uint64 {
	var s uint64
	for _, c := range cats {
		if skipLocal && c.Category == model.CatLocalhost {
			continue
		}
		if dir == 0 {
			s += c.RxBytes
		} else {
			s += c.TxBytes
		}
	}
	return s
}

func TestReconcileCategoriesEqualCountedTotal(t *testing.T) {
	var adj uint64
	flow := map[string][2]uint64{model.CatInternet: {600, 60}, model.CatLAN: {200, 20}, model.CatLocalhost: {5000, 5000}}
	apps := []model.AppSample{{AppName: "firefox", RxBytes: 800, TxBytes: 80}}
	cats, outApps := reconcile(1000, 100, 100, 10, flow, apps, &adj)
	if sum(cats, 0, true) != 1000 || sum(cats, 1, true) != 100 {
		t.Fatalf("categories do not reconcile: %+v", cats)
	}
	got := map[string]model.CatSample{}
	for _, c := range cats {
		got[c.Category] = c
	}
	if got[model.CatVPN].RxBytes != 100 || got[model.CatUnclassified].RxBytes != 100 || got[model.CatLocalhost].RxBytes != 5000 {
		t.Fatalf("unexpected breakdown %+v", got)
	}
	if last := outApps[len(outApps)-1]; last.AppName != "(unattributed)" || last.RxBytes != 100 {
		t.Fatalf("unattributed row %+v", last)
	}
	if adj != 0 {
		t.Fatal("no trimming expected")
	}
}

func TestReconcileTrimsOverAttribution(t *testing.T) {
	var adj uint64
	flow := map[string][2]uint64{model.CatInternet: {900, 0}, model.CatLAN: {300, 0}}
	cats, _ := reconcile(1000, 0, 0, 0, flow, nil, &adj)
	if sum(cats, 0, true) != 1000 || adj != 1 {
		t.Fatalf("over-attribution must be trimmed to the total: %+v adj=%d", cats, adj)
	}
}

func TestBroadcast(t *testing.T) {
	if b := broadcast(netip.MustParsePrefix("192.168.1.210/24")); b.String() != "192.168.1.255" {
		t.Fatal(b)
	}
}
