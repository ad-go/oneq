//go:build windows

// Windows service support: this relay has no built-in "service install/run" subcommand like the
// Rust client's (oneqclient service install|run); -install-windows-service does the equivalent via
// golang.org/x/sys/windows/svc/mgr (an already-transitive dependency, pulled in for free). Detecting
// whether this process is currently running AS the installed service (svc.IsWindowsService) and, if
// so, running the relay under svc.Run instead of directly, is what lets the same plain console
// program work both ways without a wrapper tool.
package main

import (
	"fmt"
	"log"
	"os"
	"strings"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const windowsServiceName = "oneqrelay-go"

// runAsServiceOrForeground runs `run` (the relay's normal, blocking startup) directly when this
// process was started from a console (the common case, and -install-windows-service's own
// invocation), or hands it to the Windows Service Control Manager when Windows itself started this
// process as the installed service — in which case `run` is started in a goroutine and this
// function reports status to the SCM until asked to stop, since `run` itself has no shutdown path
// (it blocks on log.Fatal(http.ListenAndServe(...)), matching the rest of this prototype's
// simplicity — a stop request just exits the process, same as Ctrl-C would from a console).
func runAsServiceOrForeground(run func()) {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		run()
		return
	}
	if err := svc.Run(windowsServiceName, &windowsServiceHandler{run: run}); err != nil {
		log.Fatalf("Windows service: %v", err)
	}
}

type windowsServiceHandler struct{ run func() }

func (h *windowsServiceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	s <- svc.Status{State: svc.StartPending}
	go h.run()
	s <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for req := range r {
		switch req.Cmd {
		case svc.Interrogate:
			s <- req.CurrentStatus
		case svc.Stop, svc.Shutdown:
			s <- svc.Status{State: svc.StopPending}
			os.Exit(0)
		}
	}
	return false, 0
}

// installWindowsServiceAndExit registers this same executable, with the same flags this call was
// given minus -install-windows-service itself, as an auto-start Windows service — then the caller
// is expected to exit (this never runs the relay itself). Needs an elevated (Administrator) shell;
// mgr.Connect's own error already says so when it isn't one.
func installWindowsServiceAndExit() error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve own executable path: %w", err)
	}
	var args []string
	for _, a := range os.Args[1:] {
		if strings.TrimLeft(a, "-") != "install-windows-service" {
			args = append(args, a)
		}
	}
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to the service manager (needs an elevated/Administrator shell): %w", err)
	}
	defer m.Disconnect()
	s, err := m.CreateService(windowsServiceName, exe, mgr.Config{
		DisplayName: "oneqrelay-go (oneq mesh relay)",
		Description: "server-go relay for the oneq post-quantum mesh (experimental Go rewrite)",
		StartType:   mgr.StartAutomatic,
	}, args...)
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	defer s.Close()
	log.Printf("service %q installed (args: %v) — start it with: sc start %s (or Services.msc, or Start-Service %s)",
		windowsServiceName, args, windowsServiceName, windowsServiceName)
	return nil
}
