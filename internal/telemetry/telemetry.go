// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
	"github.com/srinandan/agent-harness/internal/version"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/exporters/stdout/stdoutlog"
	"go.opentelemetry.io/otel/exporters/stdout/stdoutmetric"
	"go.opentelemetry.io/otel/exporters/stdout/stdouttrace"
	otellog "go.opentelemetry.io/otel/log"
	lognoop "go.opentelemetry.io/otel/log/noop"
	"go.opentelemetry.io/otel/metric"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.37.0"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
)

const (
	instrumentationName = "github.com/srinandan/agent-harness"
	defaultOTLPEndpoint = "https://telemetry.googleapis.com"
)

// Config controls OpenTelemetry initialization for traces, metrics, and logs.
type Config struct {
	Mode              string // "noop", "stdout", or "otlp"
	ServiceName       string
	ServiceNamespace  string
	ServiceVersion    string
	ServiceInstanceID string
	ProjectID         string
	Region            string
	OTLPEndpoint      string
	CaptureContent    bool
	LogLevel          slog.Level
	LogWriter         io.Writer
	Tokens            gcpauth.TokenProvider
}

// Provider bundles initialized OpenTelemetry signal providers, GenAI recorders,
// and a trace-correlated slog.Logger.
type Provider struct {
	TracerProvider trace.TracerProvider
	MeterProvider  metric.MeterProvider
	LoggerProvider otellog.LoggerProvider
	Tracer         trace.Tracer
	Meter          metric.Meter
	Logger         *slog.Logger
	GenAI          *GenAI

	shutdownFns []func(context.Context) error
	flushFns    []func(context.Context) error
}

// Setup initializes OpenTelemetry traces, metrics, and logs according to cfg.
func Setup(ctx context.Context, cfg Config) (*Provider, error) {
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		mode = "noop"
	}
	if cfg.ServiceName == "" {
		cfg.ServiceName = "agent-harness"
	}
	if cfg.ServiceNamespace == "" {
		cfg.ServiceNamespace = "agent-harness"
	}
	if cfg.ServiceVersion == "" {
		cfg.ServiceVersion = version.Version
	}
	if cfg.ServiceInstanceID == "" {
		cfg.ServiceInstanceID = resolveInstanceID()
	}
	if cfg.LogWriter == nil {
		cfg.LogWriter = os.Stdout
	}
	if cfg.OTLPEndpoint == "" {
		cfg.OTLPEndpoint = defaultOTLPEndpoint
	}

	// Extract only W3C TraceContext (do not accept untrusted inbound Baggage).
	otel.SetTextMapPropagator(propagation.TraceContext{})

	res := buildResource(cfg)

	switch mode {
	case "noop":
		tp := tracenoop.NewTracerProvider()
		mp := metricnoop.NewMeterProvider()
		lp := lognoop.NewLoggerProvider()
		return newProvider(cfg, tp, mp, lp, nil, nil)

	case "stdout":
		tExp, err := stdouttrace.New(stdouttrace.WithWriter(cfg.LogWriter))
		if err != nil {
			return nil, fmt.Errorf("otel stdout trace exporter: %w", err)
		}
		mExp, err := stdoutmetric.New(stdoutmetric.WithWriter(cfg.LogWriter))
		if err != nil {
			return nil, fmt.Errorf("otel stdout metric exporter: %w", err)
		}
		lExp, err := stdoutlog.New(stdoutlog.WithWriter(cfg.LogWriter))
		if err != nil {
			return nil, fmt.Errorf("otel stdout log exporter: %w", err)
		}
		tp := sdktrace.NewTracerProvider(
			sdktrace.WithResource(res),
			sdktrace.WithSampler(sdktrace.AlwaysSample()),
			sdktrace.WithBatcher(tExp),
		)
		mp := sdkmetric.NewMeterProvider(
			sdkmetric.WithResource(res),
			sdkmetric.WithReader(sdkmetric.NewPeriodicReader(mExp, sdkmetric.WithInterval(30*time.Second))),
		)
		lp := sdklog.NewLoggerProvider(
			sdklog.WithResource(res),
			sdklog.WithProcessor(sdklog.NewBatchProcessor(lExp)),
		)
		return newProvider(cfg, tp, mp, lp,
			[]func(context.Context) error{tp.Shutdown, mp.Shutdown, lp.Shutdown},
			[]func(context.Context) error{tp.ForceFlush, mp.ForceFlush, lp.ForceFlush},
		)

	case "otlp":
		return setupOTLP(ctx, cfg, res)

	default:
		return nil, fmt.Errorf("invalid OTEL_MODE %q: must be noop, stdout, or otlp", cfg.Mode)
	}
}

// NewTestProvider creates an in-memory OpenTelemetry Provider for unit tests.
func NewTestProvider(
	cfg Config,
	spanExporter sdktrace.SpanExporter,
	metricReader sdkmetric.Reader,
	logProcessor sdklog.Processor,
) (*Provider, error) {
	if cfg.ServiceName == "" {
		cfg.ServiceName = "agent-harness"
	}
	if cfg.LogWriter == nil {
		cfg.LogWriter = io.Discard
	}
	res := buildResource(cfg)

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
		sdktrace.WithSyncer(spanExporter),
	)
	mp := sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(metricReader),
	)
	lp := sdklog.NewLoggerProvider(
		sdklog.WithResource(res),
		sdklog.WithProcessor(logProcessor),
	)
	return newProvider(cfg, tp, mp, lp,
		[]func(context.Context) error{tp.Shutdown, mp.Shutdown, lp.Shutdown},
		[]func(context.Context) error{tp.ForceFlush, mp.ForceFlush, lp.ForceFlush},
	)
}

func setupOTLP(ctx context.Context, cfg Config, res *resource.Resource) (*Provider, error) {
	parsed, err := url.Parse(cfg.OTLPEndpoint)
	if err != nil || parsed.Host == "" {
		return nil, fmt.Errorf("invalid OTEL_EXPORTER_OTLP_ENDPOINT %q", cfg.OTLPEndpoint)
	}
	if err := gcpauth.ValidateEndpointURL(cfg.OTLPEndpoint); err != nil {
		return nil, fmt.Errorf("invalid OTEL_EXPORTER_OTLP_ENDPOINT %q: %w", cfg.OTLPEndpoint, err)
	}

	var httpClient *http.Client
	if strings.EqualFold(parsed.Scheme, "https") && strings.HasSuffix(strings.ToLower(parsed.Hostname()), ".googleapis.com") {
		tokens := cfg.Tokens
		if tokens == nil {
			tokens = gcpauth.NewADCTokenProvider()
		}
		httpClient = &http.Client{
			Timeout: 15 * time.Second,
			Transport: &adcRoundTripper{
				base:      http.DefaultTransport,
				tokens:    tokens,
				projectID: cfg.ProjectID,
			},
		}
	} else {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}

	insecure := strings.EqualFold(parsed.Scheme, "http")
	basePath := strings.TrimRight(parsed.Path, "/")

	traceOpts := []otlptracehttp.Option{
		otlptracehttp.WithEndpoint(parsed.Host),
		otlptracehttp.WithURLPath(basePath + "/v1/traces"),
		otlptracehttp.WithHTTPClient(httpClient),
	}
	metricOpts := []otlpmetrichttp.Option{
		otlpmetrichttp.WithEndpoint(parsed.Host),
		otlpmetrichttp.WithURLPath(basePath + "/v1/metrics"),
		otlpmetrichttp.WithHTTPClient(httpClient),
	}
	logOpts := []otlploghttp.Option{
		otlploghttp.WithEndpoint(parsed.Host),
		otlploghttp.WithURLPath(basePath + "/v1/logs"),
		otlploghttp.WithHTTPClient(httpClient),
	}
	if insecure {
		traceOpts = append(traceOpts, otlptracehttp.WithInsecure())
		metricOpts = append(metricOpts, otlpmetrichttp.WithInsecure())
		logOpts = append(logOpts, otlploghttp.WithInsecure())
	}

	tExp, err := otlptracehttp.New(ctx, traceOpts...)
	if err != nil {
		return nil, fmt.Errorf("otel otlp trace exporter: %w", err)
	}
	mExp, err := otlpmetrichttp.New(ctx, metricOpts...)
	if err != nil {
		_ = tExp.Shutdown(ctx)
		return nil, fmt.Errorf("otel otlp metric exporter: %w", err)
	}
	lExp, err := otlploghttp.New(ctx, logOpts...)
	if err != nil {
		_ = tExp.Shutdown(ctx)
		_ = mExp.Shutdown(ctx)
		return nil, fmt.Errorf("otel otlp log exporter: %w", err)
	}

	tp := sdktrace.NewTracerProvider(
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.AlwaysSample()),
		sdktrace.WithBatcher(tExp, sdktrace.WithBatchTimeout(2*time.Second)),
	)
	mp := sdkmetric.NewMeterProvider(
		sdkmetric.WithResource(res),
		sdkmetric.WithReader(sdkmetric.NewPeriodicReader(mExp, sdkmetric.WithInterval(15*time.Second))),
	)
	lp := sdklog.NewLoggerProvider(
		sdklog.WithResource(res),
		sdklog.WithProcessor(sdklog.NewBatchProcessor(lExp, sdklog.WithExportInterval(2*time.Second))),
	)

	return newProvider(cfg, tp, mp, lp,
		[]func(context.Context) error{tp.Shutdown, mp.Shutdown, lp.Shutdown},
		[]func(context.Context) error{tp.ForceFlush, mp.ForceFlush, lp.ForceFlush},
	)
}

func newProvider(
	cfg Config,
	tp trace.TracerProvider,
	mp metric.MeterProvider,
	lp otellog.LoggerProvider,
	shutdownFns []func(context.Context) error,
	flushFns []func(context.Context) error,
) (*Provider, error) {
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	otel.SetLoggerProvider(lp)

	tracer := tp.Tracer(instrumentationName, trace.WithInstrumentationVersion(version.Version))
	meter := mp.Meter(instrumentationName, metric.WithInstrumentationVersion(version.Version))
	otelLogger := lp.Logger(instrumentationName, otellog.WithInstrumentationVersion(version.Version))

	genAI, err := NewGenAI(tracer, meter, otelLogger, cfg.ServiceName, cfg.CaptureContent)
	if err != nil {
		return nil, err
	}

	var bridgeLP otellog.LoggerProvider
	if strings.ToLower(strings.TrimSpace(cfg.Mode)) != "noop" && len(shutdownFns) > 0 {
		bridgeLP = lp
	}

	return &Provider{
		TracerProvider: tp,
		MeterProvider:  mp,
		LoggerProvider: lp,
		Tracer:         tracer,
		Meter:          meter,
		Logger:         NewLogger(cfg.LogWriter, cfg.LogLevel, cfg.ProjectID, bridgeLP),
		GenAI:          genAI,
		shutdownFns:    shutdownFns,
		flushFns:       flushFns,
	}, nil
}

// ForceFlush flushes pending traces, metrics, and logs to their exporters.
// Call this before returning from long-running Cloud Run handlers so buffered
// telemetry exports before request-based CPU throttling freezes the container.
func (p *Provider) ForceFlush(ctx context.Context) error {
	if p == nil {
		return nil
	}
	var errs []error
	for _, fn := range p.flushFns {
		if fn != nil {
			if err := fn(ctx); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// Shutdown flushes and closes all registered OpenTelemetry providers.
func (p *Provider) Shutdown(ctx context.Context) error {
	if p == nil {
		return nil
	}
	var errs []error
	for _, fn := range p.shutdownFns {
		if fn != nil {
			if err := fn(ctx); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

func buildResource(cfg Config) *resource.Resource {
	attrs := []attribute.KeyValue{
		semconv.ServiceName(cfg.ServiceName),
		semconv.ServiceNamespace(cfg.ServiceNamespace),
		semconv.ServiceVersion(cfg.ServiceVersion),
		semconv.ServiceInstanceID(cfg.ServiceInstanceID),
	}
	if cfg.ProjectID != "" {
		attrs = append(attrs,
			attribute.String("gcp.project_id", cfg.ProjectID),
			attribute.String("cloud.provider", "gcp"),
			attribute.String("cloud.platform", "gcp_cloud_run"),
		)
	}
	if cfg.Region != "" {
		attrs = append(attrs, attribute.String("cloud.region", cfg.Region))
	}
	return resource.NewWithAttributes(semconv.SchemaURL, attrs...)
}

func resolveInstanceID() string {
	if rev := strings.TrimSpace(os.Getenv("K_REVISION")); rev != "" {
		if host, err := os.Hostname(); err == nil && host != "" {
			return rev + "-" + host
		}
		return rev
	}
	if host, err := os.Hostname(); err == nil && host != "" {
		return host
	}
	buf := make([]byte, 4)
	_, _ = rand.Read(buf)
	return "local-" + hex.EncodeToString(buf)
}

type adcRoundTripper struct {
	base      http.RoundTripper
	tokens    gcpauth.TokenProvider
	projectID string
}

func (rt *adcRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL != nil && !strings.EqualFold(req.URL.Scheme, "https") && !gcpauth.IsLoopbackHost(req.URL.Hostname()) {
		return nil, fmt.Errorf("otel adc token: refusing to attach credentials to non-loopback %q endpoint %q", req.URL.Scheme, req.URL.Host)
	}
	clone := req.Clone(req.Context())
	tok, err := rt.tokens.AccessToken(req.Context())
	if err != nil {
		return nil, fmt.Errorf("otel adc token: %w", err)
	}
	gcpauth.ApplyAuthHeaders(clone, tok, rt.projectID)
	base := rt.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(clone)
}
