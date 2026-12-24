package main

import "testing"

func TestServiceSID(t *testing.T) {
	// The well-known SID of the TrustedInstaller service.
	if got, want := serviceSID("TrustedInstaller"), "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"; got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestCheckExistingDataDir(t *testing.T) {
	svc := serviceSID(serviceName)
	if err := checkExistingDataDir(sidAdministrators, []string{sidSystem, sidAdministrators, svc}, svc); err != nil {
		t.Fatal(err)
	}
	if err := checkExistingDataDir("S-1-5-21-1-2-3-1001", []string{sidSystem}, svc); err == nil {
		t.Fatal("folder owned by a user accepted")
	}
	if err := checkExistingDataDir(sidSystem, []string{sidSystem, "S-1-5-32-545"}, svc); err == nil {
		t.Fatal("folder giving Users access accepted")
	}
	if got := dataDirSDDL("S-1-5-80-1"); got != "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;S-1-5-80-1)" {
		t.Fatal(got)
	}
}

func TestSwapsChildren(t *testing.T) {
	const modify, read = 0x1301bf, 0x1200a9
	for _, c := range []struct {
		mask uint32
		root bool
		want bool
	}{{read, false, false}, {modify, false, true}, {modify, true, false}, {rightDeleteChild, true, true}, {rightWriteDAC, true, true}, {rightGenericAll, true, true}} {
		if got := swapsChildren(c.mask, c.root); got != c.want {
			t.Errorf("%#x root %v: %v", c.mask, c.root, got)
		}
	}
	if serviceSID(serviceName) != "S-1-5-80-915203644-3112148627-2406429101-1778230483-781242433" {
		t.Error("datadir.ServiceSID differs:", serviceSID(serviceName))
	}
}
