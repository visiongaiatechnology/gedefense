package capture

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestSentinelTexts(t *testing.T) {
	t.Parallel()
	// The root adapter maps sentinel identity; the texts mirror the historical
	// flowguard/workerguard sentinels so root error strings do not drift.
	want := map[error]string{
		ErrUnsupported:              "flow sensor is only available on Linux",
		ErrTimeout:                  "capture poll timed out",
		ErrProcConnectorUnsupported: "proc connector netlink source is unavailable",
	}
	for sentinel, text := range want {
		if sentinel == nil || sentinel.Error() != text {
			t.Fatalf("sentinel text = %v, want %q", sentinel, text)
		}
	}
	if ErrUnsupported == ErrTimeout || ErrTimeout == ErrProcConnectorUnsupported || ErrUnsupported == ErrProcConnectorUnsupported {
		t.Fatal("sentinels must be distinct error values")
	}
}

func TestConfigNormalize(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		in   Config
		want Config
	}{
		{
			name: "empty defaults",
			in:   Config{},
			want: Config{Ports: []uint16{443, 8443}, MaxPayloadBytes: 1536},
		},
		{
			name: "valid scope unchanged",
			in:   Config{Interfaces: []string{"eth0"}, Ports: []uint16{443}, MaxPayloadBytes: 512},
			want: Config{Interfaces: []string{"eth0"}, Ports: []uint16{443}, MaxPayloadBytes: 512},
		},
		{
			name: "maxima unchanged",
			in:   Config{Interfaces: []string{"a", "b", "c", "d", "e", "f", "g", "h"}, Ports: []uint16{1, 2, 3, 4, 5, 6, 7, 8}, MaxPayloadBytes: 2048},
			want: Config{Interfaces: []string{"a", "b", "c", "d", "e", "f", "g", "h"}, Ports: []uint16{1, 2, 3, 4, 5, 6, 7, 8}, MaxPayloadBytes: 2048},
		},
		{
			name: "overlong lists truncated",
			in:   Config{Interfaces: []string{"1", "2", "3", "4", "5", "6", "7", "8", "9"}, Ports: []uint16{1, 2, 3, 4, 5, 6, 7, 8, 9}, MaxPayloadBytes: 1536},
			want: Config{Interfaces: []string{"1", "2", "3", "4", "5", "6", "7", "8"}, Ports: []uint16{1, 2, 3, 4, 5, 6, 7, 8}, MaxPayloadBytes: 1536},
		},
		{
			name: "payload below minimum defaults",
			in:   Config{Ports: []uint16{443}, MaxPayloadBytes: 511},
			want: Config{Ports: []uint16{443}, MaxPayloadBytes: 1536},
		},
		{
			name: "payload above maximum defaults",
			in:   Config{Ports: []uint16{443}, MaxPayloadBytes: 2049},
			want: Config{Ports: []uint16{443}, MaxPayloadBytes: 1536},
		},
		{
			name: "zero payload defaults",
			in:   Config{Ports: []uint16{443}, MaxPayloadBytes: 0},
			want: Config{Ports: []uint16{443}, MaxPayloadBytes: 1536},
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			before := Config{
				Interfaces:      append([]string(nil), tc.in.Interfaces...),
				Ports:           append([]uint16(nil), tc.in.Ports...),
				MaxPayloadBytes: tc.in.MaxPayloadBytes,
			}
			got := tc.in.Normalize()
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("Normalize() = %+v, want %+v", got, tc.want)
			}
			if !reflect.DeepEqual(tc.in, before) {
				t.Fatalf("Normalize mutated input: %+v, before %+v", tc.in, before)
			}
		})
	}
}

func TestValidateRequest(t *testing.T) {
	t.Parallel()
	longIface := strings.Repeat("a", 16)
	nineIface := []string{"e0", "e1", "e2", "e3", "e4", "e5", "e6", "e7", "e8"}
	ninePorts := []uint16{443, 8443, 80, 8080, 53, 123, 22, 25, 993}
	validIface := "abcdefghijklmno" // 15 bytes, the documented maximum

	cases := []struct {
		name    string
		req     *Request
		wantErr string
	}{
		{name: "nil request", req: nil, wantErr: "empty capture helper request"},
		{name: "proc_exit minimal", req: &Request{Op: "proc_exit"}},
		{name: "proc_exit with interfaces", req: &Request{Op: "proc_exit", Interfaces: []string{"eth0"}}, wantErr: "proc_exit does not accept capture parameters"},
		{name: "proc_exit with ports", req: &Request{Op: "proc_exit", Ports: []uint16{443}}, wantErr: "proc_exit does not accept capture parameters"},
		{name: "proc_exit with max payload", req: &Request{Op: "proc_exit", MaxPayloadBytes: 512}, wantErr: "proc_exit does not accept capture parameters"},
		{name: "unknown op", req: &Request{Op: "inject"}, wantErr: "unknown capture helper operation"},
		{name: "empty op", req: &Request{}, wantErr: "unknown capture helper operation"},
		{name: "capture minimal", req: &Request{Op: "capture", Ports: []uint16{443}, MaxPayloadBytes: 512}},
		{name: "capture max valid", req: &Request{
			Op:              "capture",
			Interfaces:      []string{"e0", "e1", "e2", "e3", "e4", "e5", "e6", validIface},
			Ports:           []uint16{1, 2, 3, 4, 5, 6, 7, 8},
			MaxPayloadBytes: 2048,
		}},
		{name: "too many interfaces", req: &Request{Op: "capture", Interfaces: nineIface, Ports: []uint16{443}, MaxPayloadBytes: 512}, wantErr: "capture interfaces exceed 8 entries"},
		{name: "empty interface", req: &Request{Op: "capture", Interfaces: []string{""}, Ports: []uint16{443}, MaxPayloadBytes: 512}, wantErr: fmt.Sprintf("invalid capture interface %q", "")},
		{name: "overlong interface", req: &Request{Op: "capture", Interfaces: []string{longIface}, Ports: []uint16{443}, MaxPayloadBytes: 512}, wantErr: fmt.Sprintf("invalid capture interface %q", longIface)},
		{name: "interface with space", req: &Request{Op: "capture", Interfaces: []string{"eth 0"}, Ports: []uint16{443}, MaxPayloadBytes: 512}, wantErr: fmt.Sprintf("invalid capture interface %q", "eth 0")},
		{name: "interface with slash", req: &Request{Op: "capture", Interfaces: []string{"eth/0"}, Ports: []uint16{443}, MaxPayloadBytes: 512}, wantErr: fmt.Sprintf("invalid capture interface %q", "eth/0")},
		{name: "interface with newline", req: &Request{Op: "capture", Interfaces: []string{"eth\n0"}, Ports: []uint16{443}, MaxPayloadBytes: 512}, wantErr: fmt.Sprintf("invalid capture interface %q", "eth\n0")},
		{name: "interface with NUL", req: &Request{Op: "capture", Interfaces: []string{"eth\x000"}, Ports: []uint16{443}, MaxPayloadBytes: 512}, wantErr: fmt.Sprintf("invalid capture interface %q", "eth\x000")},
		{name: "missing ports", req: &Request{Op: "capture", MaxPayloadBytes: 512}, wantErr: "capture requires 1..8 ports"},
		{name: "too many ports", req: &Request{Op: "capture", Ports: ninePorts, MaxPayloadBytes: 512}, wantErr: "capture requires 1..8 ports"},
		{name: "zero port", req: &Request{Op: "capture", Ports: []uint16{443, 0}, MaxPayloadBytes: 512}, wantErr: "capture port must be non-zero"},
		{name: "payload below minimum", req: &Request{Op: "capture", Ports: []uint16{443}, MaxPayloadBytes: 511}, wantErr: "capture max_payload_bytes must be between 512 and 2048"},
		{name: "payload above maximum", req: &Request{Op: "capture", Ports: []uint16{443}, MaxPayloadBytes: 2049}, wantErr: "capture max_payload_bytes must be between 512 and 2048"},
		{name: "payload omitted", req: &Request{Op: "capture", Ports: []uint16{443}}, wantErr: "capture max_payload_bytes must be between 512 and 2048"},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateRequest(tc.req)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("ValidateRequest() = %v, want nil", err)
				}
				return
			}
			if err == nil || err.Error() != tc.wantErr {
				t.Fatalf("ValidateRequest() = %v, want error %q", err, tc.wantErr)
			}
		})
	}
}
