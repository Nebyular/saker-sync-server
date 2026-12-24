//go:build windows

package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/Nebyular/saker-sync-server/internal/config"
	"github.com/Nebyular/saker-sync-server/internal/datadir"
	"github.com/Nebyular/saker-sync-server/internal/logging"
	"github.com/Nebyular/saker-sync-server/internal/server"
)

const (
	displayName  = "Saker Sync Server"
	firewallRule = "Saker Sync Server"
)

// runAsService runs the server under the service control manager when Windows
// started us as a service.
func runAsService() (bool, error) {
	is, err := svc.IsWindowsService()
	if err != nil || !is {
		return false, nil
	}
	data := defaultDataDir()
	fs := flag.NewFlagSet("service", flag.ContinueOnError)
	d := fs.String("data", data, "")
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "serve" {
		args = args[1:]
	}
	fs.Parse(args)
	return true, svc.Run(serviceName, &handler{data: *d})
}

type handler struct{ data string }

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	logFile, err := logging.Open(filepath.Join(h.data, "logs", "saker-sync.log"))
	if err != nil {
		return true, 1
	}
	defer logFile.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- server.Run(ctx, server.Options{DataDir: h.data, Version: version, Log: logFile}) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			cancel()
			if err != nil {
				fmt.Fprintf(logFile, "server stopped: %v\n", err)
				return true, 2
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}

// programDir is where install copies the program: a folder only administrators
// can write, so the service never runs a file a user could replace.
func programDir() string {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, "Saker Sync")
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

func runQuiet(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %v: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func install(args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	data := fs.String("data", defaultDataDir(), "data folder")
	port := fs.Int("port", 8443, "TCP port for devices and the admin pages")
	profile := fs.String("firewall-profile", "private,domain", "Windows Firewall profiles to open the port in (private,domain or any)")
	noBrowser := fs.Bool("no-browser", false, "don't open the setup page")
	takeOver := fs.Bool("take-over", false, "if the data folder exists with another owner or other access, lock it down, move it aside unused, and start with a new one")
	parse(fs, args)
	if *port < 1 || *port > 65535 {
		return errors.New("--port must be 1 to 65535")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("run this from an administrator Command Prompt or PowerShell")
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		s.Close()
		return errors.New("the service is already installed; run saker-sync.exe uninstall first to reinstall")
	}

	// 1. The program, in Program Files.
	self, err := os.Executable()
	if err != nil {
		return err
	}
	dir := programDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	exe := filepath.Join(dir, "saker-sync.exe")
	if !strings.EqualFold(filepath.Clean(self), exe) {
		if err := copyFile(self, exe); err != nil {
			return fmt.Errorf("copying the program to %s: %w", dir, err)
		}
	}
	fmt.Println("Installed the program in", dir)

	// 2. The data folder, secured before anything is written into it, then its configuration.
	sid := serviceSID(serviceName)
	if err := secureDataDir(*data, sid, *takeOver); err != nil {
		return err
	}
	fmt.Println("Limited", *data, "to SYSTEM, Administrators and the service")
	cs, err := config.Load(*data, nil)
	if err != nil {
		return err
	}
	if err := cs.Update(func(c *config.Config) { c.Addr = ":" + strconv.Itoa(*port) }); err != nil {
		return err
	}

	// 3. The service, running as its own virtual account.
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		DisplayName:      displayName,
		Description:      "Self-hosted, end-to-end encrypted sync for Saker.",
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
		ServiceStartName: `NT SERVICE\` + serviceName,
		ErrorControl:     mgr.ErrorNormal,
	}, "serve", "--data", *data)
	if err != nil {
		return fmt.Errorf("creating the service: %w", err)
	}
	defer s.Close()
	s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 2 * time.Minute},
	}, 24*60*60)
	fmt.Println("Registered the Windows service", serviceName, "(account NT SERVICE\\"+serviceName+")")

	// 4. The firewall port.
	runQuiet("netsh", "advfirewall", "firewall", "delete", "rule", "name="+firewallRule)
	if err := runQuiet("netsh", "advfirewall", "firewall", "add", "rule", "name="+firewallRule, "dir=in", "action=allow",
		"protocol=TCP", "localport="+strconv.Itoa(*port), "program="+exe, "profile="+*profile, "enable=yes"); err != nil {
		return fmt.Errorf("opening the firewall: %w", err)
	}
	fmt.Printf("Opened TCP port %d in Windows Firewall (%s networks)\n", *port, *profile)

	// 5. Start it, and show the setup code from its log.
	logPath := filepath.Join(*data, "logs", "saker-sync.log")
	var offset int64
	if st, err := os.Stat(logPath); err == nil {
		offset = st.Size()
	}
	if err := s.Start(); err != nil {
		return fmt.Errorf("starting the service: %w", err)
	}
	fmt.Println("Started the service")
	code, fingerprint := waitForSetupCode(logPath, offset, 30*time.Second)
	url := fmt.Sprintf("https://localhost:%d/admin/setup", *port)
	fmt.Println()
	fmt.Println("Open", url, "to finish setting up.")
	if code != "" {
		if fingerprint != "" {
			fmt.Println("The browser warns about the certificate, which this server made itself. Before you continue,")
			fmt.Println("view it there and check that its SHA-256 fingerprint is:")
			fmt.Println(" ", fingerprint)
		}
		fmt.Println("Setup code:", code)
	} else {
		fmt.Println("The setup code is in", logPath)
	}
	if !*noBrowser {
		exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	}
	return nil
}

func waitForSetupCode(path string, offset int64, wait time.Duration) (code, fingerprint string) {
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		if f, err := os.Open(path); err == nil {
			f.Seek(offset, io.SeekStart)
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				if s := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(sc.Text()), "│")); len(s) == 95 && strings.Count(s, ":") == 31 {
					fingerprint = s
				}
				if _, after, ok := strings.Cut(sc.Text(), "Setup code: "); ok {
					f.Close()
					return strings.TrimSpace(after), fingerprint
				}
			}
			f.Close()
		}
		time.Sleep(500 * time.Millisecond)
	}
	return "", ""
}

func uninstall(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	data := fs.String("data", defaultDataDir(), "data folder")
	removeData := fs.Bool("remove-data", false, "also delete the data folder (all users' synced data and the server secret)")
	parse(fs, args)
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("run this from an administrator Command Prompt or PowerShell")
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		if st, err := s.Control(svc.Stop); err == nil {
			for i := 0; i < 40 && st.State != svc.Stopped; i++ {
				time.Sleep(500 * time.Millisecond)
				if st, err = s.Query(); err != nil {
					break
				}
			}
		}
		if err := s.Delete(); err != nil {
			s.Close()
			return fmt.Errorf("removing the service: %w", err)
		}
		s.Close()
		fmt.Println("Removed the Windows service")
	} else {
		fmt.Println("The service wasn't installed")
	}
	if err := runQuiet("netsh", "advfirewall", "firewall", "delete", "rule", "name="+firewallRule); err == nil {
		fmt.Println("Removed the firewall rule")
	}
	if *removeData {
		if err := os.RemoveAll(*data); err != nil {
			return err
		}
		fmt.Println("Deleted", *data)
	} else {
		fmt.Println("Kept the data in", *data, "(add --remove-data to delete it)")
	}
	fmt.Println("The program stays in", programDir(), "; delete that folder if you like.")
	return nil
}

// dirSDDL for folders made above the data folder: administrators only.
const parentDirSDDL = "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

// secureParents creates the missing folders above the data folder, for
// administrators only, and refuses existing ones through which another user
// could put a different folder in its place.
func secureParents(dir, svcSID string) error {
	up := filepath.Dir(dir)
	root := up == dir
	if !root {
		if err := secureParents(up, svcSID); err != nil {
			return err
		}
		sd, err := windows.SecurityDescriptorFromString(parentDirSDDL)
		if err != nil {
			return err
		}
		if created, err := datadir.Create(dir, sd); err != nil || created {
			return err
		}
	}
	h, err := openNoFollow(dir, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if err != nil {
		return fmt.Errorf("opening %s: %w", dir, err)
	}
	defer windows.CloseHandle(h)
	refuse := func(why string) error {
		return fmt.Errorf("the data folder can't be inside %s: %s, who could replace it. Use the default data folder, or one that only administrators can change", dir, why)
	}
	info, err := handleInfo(h)
	if err != nil {
		return err
	}
	if isReparse(info.FileAttributes) || !isDir(info.FileAttributes) {
		return fmt.Errorf("the data folder can't be inside %s, which is a link or not a folder", dir)
	}
	owner, aces, err := datadir.Access(h)
	if err != nil {
		return err
	}
	if !trustedSID(owner, svcSID) {
		return refuse("it belongs to " + owner)
	}
	for _, a := range aces {
		if a.Allow && !a.InheritOnly && !trustedSID(a.SID, svcSID) && swapsChildren(a.Mask, root) {
			return refuse("it can be changed by " + a.SID)
		}
	}
	return nil
}

// secureDataDir creates the data folder with its security descriptor in one
// step, or checks an existing one (see checkExistingDataDir) through one handle
// that doesn't follow links. With takeOver, an existing folder that fails the
// check is locked down to SYSTEM and Administrators, moved aside unused, and
// replaced by a new, empty folder.
func secureDataDir(path, svcSID string, takeOver bool) error {
	sd, err := windows.SecurityDescriptorFromString(dataDirSDDL(svcSID))
	if err != nil {
		return err
	}
	if path, err = filepath.Abs(path); err != nil {
		return err
	}
	if err := secureParents(filepath.Dir(path), svcSID); err != nil {
		return err
	}
	if created, err := datadir.Create(path, sd); err != nil || created {
		return err // new, with the right owner and access list from the start
	}
	access := uint32(securityAccess | windows.FILE_READ_ATTRIBUTES | windows.FILE_LIST_DIRECTORY)
	if takeOver {
		if err := enablePrivileges("SeTakeOwnershipPrivilege", "SeBackupPrivilege", "SeRestorePrivilege"); err != nil {
			return fmt.Errorf("--take-over needs an administrator's privileges: %w", err)
		}
		access |= windows.DELETE // to rename this very folder aside
	}
	h, err := openNoFollow(path, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if err != nil {
		if takeOver {
			return fmt.Errorf("opening %s: %w", path, err)
		}
		return fmt.Errorf("opening %s: %w. Check it, then delete it, or run install again with --take-over", path, err)
	}
	closeH := func() { windows.CloseHandle(h) }
	info, err := handleInfo(h)
	if err != nil {
		closeH()
		return err
	}
	if isReparse(info.FileAttributes) || !isDir(info.FileAttributes) {
		closeH()
		return fmt.Errorf("%s exists but isn't a plain folder (it's a file, link or junction); remove it and install again", path)
	}
	owner, aces, err := datadir.Access(h)
	if err != nil {
		closeH()
		return err
	}
	var sids []string
	for _, a := range aces {
		sids = append(sids, a.SID)
	}
	problem := checkExistingDataDir(owner, sids, svcSID)
	if problem == nil {
		problem = checkOwners(h, path, svcSID)
	}
	if problem == nil {
		// Ours: give the folder and everything in it their owner and access list.
		defer closeH()
		fileSD, err := windows.SecurityDescriptorFromString(dataFileSDDL(svcSID))
		if err != nil {
			return err
		}
		if err := lockTree(h, path, sd, fileSD); err != nil {
			return fmt.Errorf("setting permissions: %w", err)
		}
		return nil
	}
	if !takeOver {
		closeH()
		return fmt.Errorf("the data folder %s already exists and %v. Someone else may have created it to keep access. "+
			"Check it, then delete it, or run install again with --take-over (which moves it aside and starts afresh)", path, problem)
	}
	aside, err := takeOverDataDir(path, h) // closes h
	if err != nil {
		return err
	}
	created, err := datadir.Create(path, sd)
	if err != nil {
		return err
	}
	if !created {
		return fmt.Errorf("%s was created again right after the old folder was moved aside to %s; check it, then run install again", path, aside)
	}
	fmt.Println("The existing data folder", path, "wasn't safe to use ("+problem.Error()+").")
	fmt.Println("Moved it to", aside, "(now owned by Administrators; SYSTEM and Administrators only).")
	fmt.Println("NOTHING from it is used: its configuration, server secret, certificates, database and logs may have been")
	fmt.Println("planted by someone else. If you know it's genuine, stop the service and copy its contents back yourself.")
	fmt.Println("Created a new, empty data folder", path)
	return nil
}
