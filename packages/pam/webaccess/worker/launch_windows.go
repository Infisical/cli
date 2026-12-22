package worker

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Every app package can read most of the Windows directory, so no file on every machine would show the sandbox
// working. The probe needs its temporary file here.
const fallbackProbeFile = ""

// The worker runs in an AppContainer with no capabilities: no network, loopback included, and only the files and
// registry keys Windows opens to every less privileged app package, which the gateway's own aren't.
const appContainerPrefix = "Infisical.PamWebAccessWorker"

var appContainerStarts atomic.Uint64

// newAppContainerName names the AppContainer for one start of the worker. Its profile exists only while the worker
// starts, so gateways on one host sharing a name would delete it from under each other.
func newAppContainerName() string {
	return fmt.Sprintf("%s.%d.%d", appContainerPrefix, os.Getpid(), appContainerStarts.Add(1))
}

const (
	procThreadAttributeSecurityCapabilities         = 0x00020009
	procThreadAttributeAllApplicationPackagesPolicy = 0x0002000F
	processCreationAllApplicationPackagesOptOut     = 1
	hresultAlreadyExists                            = 0x800700B7
)

var (
	userenv                                       = windows.NewLazySystemDLL("userenv.dll")
	procCreateAppContainerProfile                 = userenv.NewProc("CreateAppContainerProfile")
	procDeleteAppContainerProfile                 = userenv.NewProc("DeleteAppContainerProfile")
	procDeriveAppContainerSidFromAppContainerName = userenv.NewProc("DeriveAppContainerSidFromAppContainerName")
	procGlobalMemoryStatusEx                      = windows.NewLazySystemDLL("kernel32.dll").NewProc("GlobalMemoryStatusEx")
)

type securityCapabilities struct {
	AppContainerSid *windows.SID
	Capabilities    *windows.SIDAndAttributes
	CapabilityCount uint32
	Reserved        uint32
}

func defaultExecutable() (string, error) {
	return os.Executable()
}

func launch(exe string, env []string, memoryLimit uint64) (*child, error) {
	exe, err := filepath.Abs(exe)
	if err != nil {
		return nil, err
	}

	appContainer := newAppContainerName()
	sid, err := appContainerSID(appContainer)
	if err != nil {
		return nil, err
	}
	defer windows.FreeSid(sid)
	// CreateProcess needs the AppContainer's profile, but the profile holds a folder the worker could write to, so it
	// only exists while the worker starts
	defer deleteAppContainerProfile(appContainer)

	job, err := workerJob(memoryLimit)
	if err != nil {
		return nil, err
	}

	var childEnds, parentEnds []windows.Handle
	closeHandles := func(handles []windows.Handle) {
		for _, h := range handles {
			_ = windows.CloseHandle(h)
		}
	}
	fail := func(err error) (*child, error) {
		closeHandles(childEnds)
		closeHandles(parentEnds)
		_ = windows.CloseHandle(job)
		return nil, err
	}

	stdinR, stdinW, err := inheritablePipe(true)
	if err != nil {
		return fail(err)
	}
	childEnds, parentEnds = append(childEnds, stdinR), append(parentEnds, stdinW)
	stdoutR, stdoutW, err := inheritablePipe(false)
	if err != nil {
		return fail(err)
	}
	childEnds, parentEnds = append(childEnds, stdoutW), append(parentEnds, stdoutR)
	stderrR, stderrW, err := inheritablePipe(false)
	if err != nil {
		return fail(err)
	}
	childEnds, parentEnds = append(childEnds, stderrW), append(parentEnds, stderrR)

	attributes, err := windows.NewProcThreadAttributeList(3)
	if err != nil {
		return fail(err)
	}
	defer attributes.Delete()
	inherited := []windows.Handle{stdinR, stdoutW, stderrW}
	if err := attributes.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&inherited[0]), uintptr(len(inherited))*unsafe.Sizeof(inherited[0])); err != nil {
		return fail(err)
	}
	capabilities := securityCapabilities{AppContainerSid: sid}
	if err := attributes.Update(procThreadAttributeSecurityCapabilities, unsafe.Pointer(&capabilities), unsafe.Sizeof(capabilities)); err != nil {
		return fail(err)
	}
	// Windows grants every app package read access to much of the registry, the gateway account's
	// HKEY_CURRENT_USER\Software and Environment keys included. A less privileged AppContainer doesn't count as one.
	// Winsock can't start in it either, after which Go treats every file the worker opens as a socket: only its
	// standard streams work.
	optOut := uint32(processCreationAllApplicationPackagesOptOut)
	if err := attributes.Update(procThreadAttributeAllApplicationPackagesPolicy, unsafe.Pointer(&optOut), unsafe.Sizeof(optOut)); err != nil {
		return fail(err)
	}

	startup := windows.StartupInfoEx{ProcThreadAttributeList: attributes.List()}
	startup.Cb = uint32(unsafe.Sizeof(startup))
	startup.Flags = windows.STARTF_USESTDHANDLES
	startup.StdInput, startup.StdOutput, startup.StdErr = stdinR, stdoutW, stderrW

	commandLine, err := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{exe, Subcommand}))
	if err != nil {
		return fail(err)
	}
	application, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return fail(err)
	}
	block, err := environmentBlock(env)
	if err != nil {
		return fail(err)
	}

	var info windows.ProcessInformation
	// Detached, since a console would start conhost.exe inside the job, which has room for the worker alone
	flags := uint32(windows.CREATE_SUSPENDED | windows.CREATE_UNICODE_ENVIRONMENT | windows.EXTENDED_STARTUPINFO_PRESENT |
		windows.DETACHED_PROCESS | windows.BELOW_NORMAL_PRIORITY_CLASS)
	err = windows.CreateProcess(application, commandLine, nil, nil, true, flags, &block[0], nil, &startup.StartupInfo, &info)
	if err != nil {
		return fail(err)
	}
	closeHandles(childEnds)
	childEnds = nil

	if err := windows.AssignProcessToJobObject(job, info.Process); err != nil {
		_ = windows.TerminateProcess(info.Process, 1)
		_ = windows.CloseHandle(info.Thread)
		_ = windows.CloseHandle(info.Process)
		return fail(fmt.Errorf("failed to confine the worker to its job object: %w", err))
	}
	if _, err := windows.ResumeThread(info.Thread); err != nil {
		_ = windows.TerminateProcess(info.Process, 1)
		_ = windows.CloseHandle(info.Thread)
		_ = windows.CloseHandle(info.Process)
		return fail(err)
	}
	_ = windows.CloseHandle(info.Thread)

	// Once wait closes the handle its value can name another object, so kill must not use it after that
	var handleMu sync.Mutex
	process, closed := info.Process, false
	return &child{
		pid:    int(info.ProcessId),
		stdin:  os.NewFile(uintptr(stdinW), "worker-stdin"),
		stdout: os.NewFile(uintptr(stdoutR), "worker-stdout"),
		stderr: os.NewFile(uintptr(stderrR), "worker-stderr"),
		kill: func() error {
			handleMu.Lock()
			defer handleMu.Unlock()
			if closed {
				return nil
			}
			return windows.TerminateProcess(process, 1)
		},
		wait: func() error {
			_, waitErr := windows.WaitForSingleObject(process, windows.INFINITE)
			var code uint32
			codeErr := windows.GetExitCodeProcess(process, &code)

			handleMu.Lock()
			closed = true
			_ = windows.CloseHandle(process)
			_ = windows.CloseHandle(job)
			handleMu.Unlock()

			switch {
			case waitErr != nil:
				return waitErr
			case codeErr != nil:
				return codeErr
			case code != 0:
				return fmt.Errorf("exit status %d", code)
			}
			return nil
		},
	}, nil
}

func appContainerSID(appContainer string) (*windows.SID, error) {
	name, err := windows.UTF16PtrFromString(appContainer)
	if err != nil {
		return nil, err
	}
	var sid *windows.SID
	hr, _, _ := procCreateAppContainerProfile.Call(
		uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)), 0, 0,
		uintptr(unsafe.Pointer(&sid)))
	if hr == 0 {
		return sid, nil
	}
	// The profile exists from an earlier start, or this account can't create one; the SID works either way
	derived, _, _ := procDeriveAppContainerSidFromAppContainerName.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&sid)))
	if derived != 0 {
		if uint32(hr) == hresultAlreadyExists {
			return nil, fmt.Errorf("failed to find the sandbox's AppContainer (HRESULT 0x%08x)", uint32(derived))
		}
		return nil, fmt.Errorf("failed to create the sandbox's AppContainer (HRESULT 0x%08x)", uint32(hr))
	}
	return sid, nil
}

func deleteAppContainerProfile(appContainer string) {
	name, err := windows.UTF16PtrFromString(appContainer)
	if err != nil {
		return
	}
	_, _, _ = procDeleteAppContainerProfile.Call(uintptr(unsafe.Pointer(name)))
}

// workerJob holds the worker: Windows ends it past its memory limit and when the gateway exits, starts no other
// process in it, and keeps it off the desktop and the clipboard.
func workerJob(memoryLimit uint64) (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
		windows.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION |
		windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY |
		windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS
	limits.BasicLimitInformation.ActiveProcessLimit = 1
	limits.ProcessMemoryLimit = uintptr(memoryLimit)
	ui := windows.JOBOBJECT_BASIC_UI_RESTRICTIONS{UIRestrictionsClass: windows.JOB_OBJECT_UILIMIT_DESKTOP |
		windows.JOB_OBJECT_UILIMIT_DISPLAYSETTINGS | windows.JOB_OBJECT_UILIMIT_EXITWINDOWS |
		windows.JOB_OBJECT_UILIMIT_GLOBALATOMS | windows.JOB_OBJECT_UILIMIT_HANDLES |
		windows.JOB_OBJECT_UILIMIT_READCLIPBOARD | windows.JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS |
		windows.JOB_OBJECT_UILIMIT_WRITECLIPBOARD}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectBasicUIRestrictions,
		uintptr(unsafe.Pointer(&ui)), uint32(unsafe.Sizeof(ui))); err != nil {
		_ = windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

// inheritablePipe returns a pipe whose child end, the read end when childReads, alone can be inherited.
func inheritablePipe(childReads bool) (read, write windows.Handle, err error) {
	attributes := windows.SecurityAttributes{InheritHandle: 1}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	if err := windows.CreatePipe(&read, &write, &attributes, 0); err != nil {
		return 0, 0, err
	}
	parentEnd := read
	if childReads {
		parentEnd = write
	}
	if err := windows.SetHandleInformation(parentEnd, windows.HANDLE_FLAG_INHERIT, 0); err != nil {
		_ = windows.CloseHandle(read)
		_ = windows.CloseHandle(write)
		return 0, 0, err
	}
	return read, write, nil
}

// environmentBlock is env as CreateProcess takes it. Windows components the runtime loads need SystemRoot, and
// CreateProcess refuses an AppContainer without LOCALAPPDATA, which it points at the AppContainer's own folder.
func environmentBlock(env []string) ([]uint16, error) {
	entries := append([]string{}, env...)
	if root := os.Getenv("SystemRoot"); root != "" {
		entries = append(entries, "SystemRoot="+root)
	}
	localAppData, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		return nil, fmt.Errorf("failed to find the local app data folder: %w", err)
	}
	entries = append(entries, "LOCALAPPDATA="+localAppData)
	sort.Slice(entries, func(i, j int) bool { return strings.ToUpper(entries[i]) < strings.ToUpper(entries[j]) })
	var block []uint16
	for _, entry := range entries {
		encoded, err := windows.UTF16FromString(entry)
		if err != nil {
			return nil, err
		}
		block = append(block, encoded...)
	}
	return append(block, 0), nil
}

// MEMORYSTATUSEX, which x/sys/windows doesn't define
type memoryStatus struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

func machineMemoryLimit() uint64 {
	status := memoryStatus{Length: uint32(unsafe.Sizeof(memoryStatus{}))}
	if ok, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&status))); ok == 0 {
		return 0
	}
	return status.TotalPhys
}
