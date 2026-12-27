//go:build linux

package interop_test

import (
	"bufio"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type legacyManagementSession struct {
	conn net.Conn
	mu   sync.Mutex
}

func (s *legacyManagementSession) send(line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = fmt.Fprintln(s.conn, line)
}

func (s *legacyManagementSession) allow(cid, kid int) {
	s.send(fmt.Sprintf("client-auth-nt %d %d", cid, kid))
}

func (s *legacyManagementSession) deny(cid, kid int, reason, clientReason string) {
	s.send(fmt.Sprintf("client-deny %d %d %q %q", cid, kid, reason, clientReason))
}

func freeManagementPort(t *testing.T) int {
	t.Helper()
	socket, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := socket.Addr().(*net.TCPAddr).Port
	if err := socket.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}

func dialLegacyManagement(t *testing.T, port int) net.Conn {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 250*time.Millisecond)
		if err == nil {
			t.Cleanup(func() { _ = conn.Close() })
			return conn
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial legacy management interface: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func serveLegacyManagement(t *testing.T, conn net.Conn, handle func(*legacyManagementSession, int, int, map[string]string, bool)) {
	t.Helper()
	reader := bufio.NewReader(conn)
	session := &legacyManagementSession{conn: conn}
	go func() {
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			reauth := strings.HasPrefix(line, ">CLIENT:REAUTH,")
			if !reauth && !strings.HasPrefix(line, ">CLIENT:CONNECT,") {
				continue
			}
			parts := strings.Split(line, ",")
			if len(parts) < 3 {
				continue
			}
			cid, errCID := strconv.Atoi(parts[1])
			kid, errKID := strconv.Atoi(parts[2])
			if errCID != nil || errKID != nil {
				continue
			}
			env := make(map[string]string)
			for {
				envLine, err := reader.ReadString('\n')
				if err != nil {
					return
				}
				envLine = strings.TrimRight(envLine, "\r\n")
				if envLine == ">CLIENT:ENV,END" {
					break
				}
				if value, ok := strings.CutPrefix(envLine, ">CLIENT:ENV,"); ok {
					name, data, found := strings.Cut(value, "=")
					if found {
						env[name] = data
					}
				}
			}
			handle(session, cid, kid, env, reauth)
		}
	}()
}
