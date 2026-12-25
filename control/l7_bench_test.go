// STATUS: DIAMANT VGT SUPREME
package main

// AP5 (6.4.3): hot-path benchmarks for the L7 inspection engine. They are
// intentionally excluded from normal test runs and provide a reproducible
// before/after number for the detector/decoder changes.

import (
	"context"
	"strings"
	"testing"
)

func l7BenchEngine(b testing.TB, cfg L7Config) *L7Engine {
	b.Helper()
	cfg.Enabled = true
	cfg.Mode = "block"
	cfg.ClientRatePerMinute = 1_000_000
	cfg.ClientRateBurst = 1_000_000
	cfg.SensitiveRatePerMinute = 1_000_000
	cfg.SensitiveRateBurst = 1_000_000
	cfg.SensitiveGlobalRatePerMinute = 1_000_000
	cfg.SensitiveGlobalRateBurst = 1_000_000
	engine, err := NewL7Engine(cfg, nil, nil)
	if err != nil {
		b.Fatal(err)
	}
	engine.SetCanBlockForTest(func() bool { return true })
	return engine
}

func BenchmarkL7InspectBenign(b *testing.B) {
	cfg := l7TestConfig()
	engine := l7BenchEngine(b, cfg)
	request := l7Request("/index.php?q=Please+select+a+union+contract+from+our+table&page=2")
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := engine.Inspect(ctx, request); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkL7InspectAttack(b *testing.B) {
	cfg := l7TestConfig()
	engine := l7BenchEngine(b, cfg)
	request := l7Request("/index.php?id=1%27%20OR%20%271%27%3D%271&x=%3Cbody%20onload%3Dalert(1)%3E")
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := engine.Inspect(ctx, request); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkL7NormalizeBenign(b *testing.B) {
	cfg := l7TestConfig()
	normalizer := NewL7Normalizer(cfg)
	request := l7Request("/index.php?q=Please+select+a+union+contract+from+our+table&page=2")
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := normalizer.Normalize(request); err != nil {
			b.Fatal(err)
		}
	}
	_ = ctx
}

func TestL7WAF643RateLimitIsSeparatedFromWAFDecision(t *testing.T) {
	t.Parallel()
	cfg := l7TestConfig()
	cfg.Mode = "block"
	cfg.ClientRatePerMinute = 1
	cfg.ClientRateBurst = 1
	engine, err := NewL7Engine(cfg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine.SetCanBlockForTest(func() bool { return true })
	request := l7Request("/index.php?q=hello")
	if _, err := engine.Inspect(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	limited, err := engine.Inspect(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	if limited.Decision != "block" || !limited.RateLimit {
		t.Fatalf("the rate-limit decision is not marked separately: %+v", limited)
	}
	for _, finding := range limited.Findings {
		if !strings.HasPrefix(finding.RuleID, "L7.RATE_LIMIT.") {
			t.Fatalf("a rate-limit decision carried a WAF finding: %+v", finding)
		}
	}
	// A WAF finding with the limiter disabled/saturated elsewhere must win and
	// must never be classified as a pure rate limit (HTTP 403, not 429).
	blockEngine := l7BenchEngine(t, l7TestConfig())
	attack := l7WAF643Query(t, blockEngine, "<body onload=alert('test1')>")
	if attack.Decision != "block" || attack.RateLimit {
		t.Fatalf("a WAF block was misclassified as rate limit: %+v", attack)
	}
}
