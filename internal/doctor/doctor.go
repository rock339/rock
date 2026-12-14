// Package doctor checks whether this host can run rock's datapath.
package doctor

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/rockproxy/rock/internal/compiler"
	"github.com/rockproxy/rock/internal/config"
	"github.com/rockproxy/rock/internal/datapath"
)

type Status string

const (
	Pass Status = "PASS"
	Warn Status = "WARN"
	Fail Status = "FAIL"
)

type Check struct {
	Name   string `json:"name"`
	Status Status `json:"status"`
	Detail string `json:"detail"`
	Hint   string `json:"hint,omitempty"`
}

type Report struct {
	GeneratedAt time.Time `json:"generated_at"`
	Checks      []Check   `json:"checks"`
}

func (r Report) OK() bool {
	for _, c := range r.Checks {
		if c.Status == Fail {
			return false
		}
	}
	return true
}

// Probe is the environment surface the doctor inspects. Tests substitute it.
type Probe interface {
	KernelRelease() (string, error)
	HasBTF() (bool, string)
	Capabilities() (map[string]bool, string)
	Object() (bool, string)
	MemAvailable() (uint64, error)
	LookPath(name string) (string, bool)
}

// Options controls the optional config check.
type Options struct {
	ConfigPath string
}

// Run inspects the real host.
func Run(opts Options) Report { return RunWith(RealProbe{}, opts) }

// RunWith inspects the supplied probe.
func RunWith(p Probe, opts Options) Report {
	rep := Report{GeneratedAt: time.Now().UTC()}
	add := func(name string, st Status, detail, hint string) {
		rep.Checks = append(rep.Checks, Check{Name: name, Status: st, Detail: detail, Hint: hint})
	}

	rel, err := p.KernelRelease()
	if err != nil {
		add("kernel", Fail, "cannot read kernel release: "+err.Error(), "")
	} else if major, minor, ok := parseKernel(rel); !ok {
		add("kernel", Warn, "unrecognised kernel release "+rel, "rock requires Linux >= 5.17")
	} else if major < 5 || (major == 5 && minor < 17) {
		add("kernel", Fail, fmt.Sprintf("%s is older than 5.17", rel), "bpf_loop requires Linux 5.17+")
	} else {
		add("kernel", Pass, rel+" >= 5.17", "")
	}

	hasBTF, btfDetail := p.HasBTF()
	if hasBTF {
		add("btf", Pass, btfDetail, "")
	} else {
		add("btf", Fail, btfDetail, "enable CONFIG_DEBUG_INFO_BTF=y and rebuild the kernel (decision D3); OpenWrt images usually need a custom build")
	}

	caps, capDetail := p.Capabilities()
	need := []struct {
		name string
		bit  int
		hard bool
	}{
		{"cap_bpf", 39, true},
		{"cap_net_admin", 12, true},
		{"cap_sys_admin", 21, false},
	}
	for _, c := range need {
		if caps[c.name] {
			add(c.name, Pass, "present", "")
			continue
		}
		if c.hard {
			add(c.name, Fail, "missing", "run as root with CAP_BPF+CAP_NET_ADMIN, or grant them via systemd AmbientCapabilities")
		} else {
			add(c.name, Warn, "missing; network namespace creation may fail", "needed to create /run/netns/rockns")
		}
	}
	add("capabilities", Pass, capDetail, "")

	hasObj, objDetail := p.Object()
	if hasObj {
		add("ebpf_object", Pass, objDetail, "")
	} else {
		add("ebpf_object", Fail, objDetail, "run `make ebpf` (clang + libbpf headers) and rebuild, or install /usr/lib/rock/rock_bpfel.o")
	}

	if avail, err := p.MemAvailable(); err != nil {
		add("memory", Warn, "cannot read MemAvailable: "+err.Error(), "")
	} else if avail < 128<<20 {
		add("memory", Warn, fmt.Sprintf("%d MiB available", avail>>20), "use the `lite` map budget or a device with more RAM")
	} else {
		add("memory", Pass, fmt.Sprintf("%d MiB available", avail>>20), "")
	}

	if _, ok := p.LookPath("tc"); ok {
		add("tc", Pass, "tc found", "")
	} else {
		add("tc", Warn, "tc not found (rock attaches through netlink; tc is only used for diagnostics)", "install iproute2")
	}

	if opts.ConfigPath != "" {
		cfg, _, err := config.Load(opts.ConfigPath)
		if err != nil {
			add("config", Fail, err.Error(), "fix the config; `rock validate -c <file>` gives the same diagnostics")
		} else if _, err := compiler.Compile(cfg); err != nil {
			add("config", Fail, "rule compile: "+err.Error(), "")
		} else {
			add("config", Pass, opts.ConfigPath+" is valid", "")
		}
	}
	return rep
}

func parseKernel(rel string) (int, int, bool) {
	parts := strings.SplitN(strings.TrimSpace(rel), ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	major, err1 := strconv.Atoi(parts[0])
	minorPart := parts[1]
	for i, r := range minorPart {
		if r < '0' || r > '9' {
			minorPart = minorPart[:i]
			break
		}
	}
	minor, err2 := strconv.Atoi(minorPart)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return major, minor, true
}

// RealProbe reads the live system.
type RealProbe struct{}

func (RealProbe) KernelRelease() (string, error) {
	b, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func (RealProbe) HasBTF() (bool, string) {
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return false, "/sys/kernel/btf/vmlinux is missing"
	}
	return true, "/sys/kernel/btf/vmlinux present"
}

func (RealProbe) Capabilities() (map[string]bool, string) {
	out := map[string]bool{}
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return out, "cannot read /proc/self/status"
	}
	var eff uint64
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			hex := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			eff, _ = strconv.ParseUint(hex, 16, 64)
		}
	}
	names := map[string]int{"cap_bpf": 39, "cap_net_admin": 12, "cap_sys_admin": 21, "cap_perfmon": 38, "cap_net_raw": 13}
	for n, bit := range names {
		out[n] = eff&(1<<uint(bit)) != 0
	}
	return out, fmt.Sprintf("CapEff=0x%x", eff)
}

func (RealProbe) Object() (bool, string) {
	if datapath.HasEmbeddedObject() {
		return true, "embedded " + datapath.ObjectName
	}
	if _, err := os.Stat("/usr/lib/rock/rock_bpfel.o"); err == nil {
		return true, "/usr/lib/rock/rock_bpfel.o"
	}
	return false, "no compiled object (embedded or /usr/lib/rock/rock_bpfel.o)"
}

func (RealProbe) MemAvailable() (uint64, error) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "MemAvailable:") {
			f := strings.Fields(line)
			if len(f) >= 2 {
				kb, err := strconv.ParseUint(f[1], 10, 64)
				if err == nil {
					return kb * 1024, nil
				}
			}
		}
	}
	return 0, fmt.Errorf("MemAvailable not found")
}

func (RealProbe) LookPath(name string) (string, bool) {
	for _, dir := range strings.Split(os.Getenv("PATH"), ":") {
		p := dir + "/" + name
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, true
		}
	}
	return "", false
}
