package main

import (
	"strings"
	"testing"
)

const sampleTrace = `1073 1797079416.100000 execve("/usr/bin/sh", ["sh", "-c", "echo \"hi\"\n caf\303\251"], 0x7ffd /* 20 vars */) = 0 <0.000200>
1073 1797079416.200000 openat(AT_FDCWD</workspace>, "out.txt", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3</workspace/out.txt> <0.000017>
1073 1797079416.300000 openat(AT_FDCWD</workspace>, "/home/agent/.ssh/id_rsa", O_RDONLY) = -1 ENOENT (No such file or directory) <0.000010>
1074 1797079416.400000 connect(5<TCP:[10.89.0.3:60826]>, {sa_family=AF_INET, sin_port=htons(8080), sin_addr=inet_addr("10.89.0.1")}, 16 <unfinished ...>
1075 1797079416.450000 connect(3<TCP:[0]>, {sa_family=AF_INET, sin_port=htons(443), sin_addr=inet_addr("1.1.1.1")}, 16) = -1 ENETUNREACH (Network is unreachable) <0.000020>
1074 1797079416.500000 <... connect resumed>) = 0 <0.100000>
1075 1797079416.550000 --- SIGCHLD {si_signo=SIGCHLD} ---
1075 1797079416.600000 unlinkat(AT_FDCWD</workspace>, "/tmp/x", 0) = 0 <0.000054>
1075 1797079416.700000 renameat2(AT_FDCWD</workspace>, "a", AT_FDCWD</workspace>, "b", RENAME_NOREPLACE) = 0 <0.000054>
1075 1797079416.800000 +++ exited with 0 +++
`

func TestSummary(t *testing.T) {
	s := newSummary()
	if err := parseStrace(strings.NewReader(sampleTrace), s.add); err != nil {
		t.Fatal(err)
	}
	if s.total != 7 {
		t.Errorf("total = %d, want 7", s.total)
	}
	if len(s.execs) != 1 || s.execs[0].exe != "/usr/bin/sh" {
		t.Fatalf("execs = %+v", s.execs)
	}
	if got, want := s.execs[0].argv[2], "echo \"hi\"\n café"; got != want {
		t.Errorf("argv[2] = %q, want %q", got, want)
	}
	if s.written["/workspace/out.txt"] != 1 || len(s.written) != 1 {
		t.Errorf("written = %v", s.written)
	}
	if len(s.sensitive) != 0 {
		t.Errorf("failed open counted as sensitive: %v", s.sensitive)
	}
	if len(s.connects) != 2 {
		t.Fatalf("connects = %+v", s.connects)
	}
	// Order follows completion: the direct attempt finished before the resumed one.
	if c := s.connects[0]; c.addr != "1.1.1.1:443" || c.errors["ENETUNREACH"] != 1 {
		t.Errorf("connects[0] = %+v", c)
	}
	if c := s.connects[1]; c.addr != "10.89.0.1:8080" || c.count != 1 || len(c.errors) != 0 {
		t.Errorf("connects[1] = %+v", c)
	}
	if len(s.deleted) != 1 || s.deleted[0] != "/tmp/x" {
		t.Errorf("deleted = %v", s.deleted)
	}
	if len(s.renamed) != 1 || s.renamed[0] != [2]string{"a", "b"} {
		t.Errorf("renamed = %v", s.renamed)
	}
}
