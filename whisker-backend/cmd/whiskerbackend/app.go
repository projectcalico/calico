// Copyright (c) 2025-2026 Tigera, Inc. All rights reserved.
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

package whiskerbackend

import (
	"context"

	"github.com/sirupsen/logrus"
	"google.golang.org/grpc"

	calicotls "github.com/projectcalico/calico/crypto/pkg/tls"
	"github.com/projectcalico/calico/goldmane/pkg/client"
	"github.com/projectcalico/calico/lib/httpmachinery/pkg/apiutil"
	"github.com/projectcalico/calico/lib/httpmachinery/pkg/server"
	gorillaadpt "github.com/projectcalico/calico/lib/httpmachinery/pkg/server/adaptors/gorilla"
	"github.com/projectcalico/calico/lib/logrusr"
	"github.com/projectcalico/calico/lib/std/log"
	"github.com/projectcalico/calico/libcalico-go/lib/health"
	whiskerv1 "github.com/projectcalico/calico/whisker-backend/pkg/apis/v1"
	"github.com/projectcalico/calico/whisker-backend/pkg/config"
	v1 "github.com/projectcalico/calico/whisker-backend/pkg/handlers/v1"
	goldmaneupstream "github.com/projectcalico/calico/whisker-backend/pkg/upstream/goldmane"
)

const healthReporterName = "whisker-backend"

// Option customizes Run. Production wiring needs none; options exist for tests.
type Option func(*runOptions)

type runOptions struct {
	newBackend func(cfg *config.Config) (whiskerv1.FlowsBackend, []apiutil.Middleware, []v1.FlowsOption)
}

// WithFlowsBackend serves flows from the given backend instead of the Goldmane
// backend Run builds, with no endpoint middleware or flow handler options. For
// tests that exercise the HTTP surface against a bespoke upstream.
func WithFlowsBackend(backend whiskerv1.FlowsBackend) Option {
	return func(o *runOptions) {
		o.newBackend = func(*config.Config) (whiskerv1.FlowsBackend, []apiutil.Middleware, []v1.FlowsOption) {
			return backend, nil, nil
		}
	}
}

func Run(ctx context.Context, cfg *config.Config, options ...Option) {
	log.SetDefaultLogger(logrusr.New(logrus.StandardLogger()))

	// Config fields are file paths and host:port only — no inline credentials or key material.
	logrus.WithField("cfg", cfg.String()).Info("Applying configuration...")

	runOpts := runOptions{
		newBackend: func(cfg *config.Config) (whiskerv1.FlowsBackend, []apiutil.Middleware, []v1.FlowsOption) {
			return newGoldmaneBackend(cfg), nil, nil
		},
	}
	for _, o := range options {
		o(&runOpts)
	}
	backend, endpointMiddleware, flowsOpts := runOpts.newBackend(cfg)

	opts := []server.Option{
		server.WithAddr(cfg.HostAddr()),
	}

	if cfg.ServerTLSCertPath == "" || cfg.ServerTLSKeyPath == "" {
		logrus.Fatal("SERVER_TLS_CERT_PATH and SERVER_TLS_KEY_PATH must be set.")
	}
	tlsConfig, err := calicotls.NewTLSConfig()
	if err != nil {
		logrus.WithError(err).Fatal("Failed to create TLS config.")
	}
	opts = append(opts,
		server.WithTLSConfig(tlsConfig),
		server.WithTLSFiles(cfg.ServerTLSCertPath, cfg.ServerTLSKeyPath),
	)

	flowsAPI := v1.NewFlows(backend, flowsOpts...)
	endpoints := withMiddleware(flowsAPI.APIs(), endpointMiddleware...)

	srv, err := server.NewHTTPServer(
		gorillaadpt.NewRouter(),
		endpoints,
		opts...,
	)
	if err != nil {
		logrus.WithError(err).Fatal("Failed to create server.")
	}

	healthAggregator := newHealthAggregator(cfg)

	logrus.Infof("Listening on %s.", cfg.HostAddr())
	if err := srv.ListenAndServeTLS(ctx); err != nil {
		logrus.WithError(err).Fatal("Failed to start server.")
	}

	healthAggregator.Report(healthReporterName, &health.HealthReport{Live: true, Ready: true})

	if err := srv.WaitForShutdown(); err != nil {
		logrus.WithError(err).Fatal("An unexpected error occurred while waiting for shutdown.")
	}
}

// withMiddleware appends the given middleware to every endpoint, after any the
// endpoint declares for itself. Applying it to the whole list means an endpoint
// added later cannot be served unauthenticated by accident.
func withMiddleware(endpoints []apiutil.Endpoint, middleware ...apiutil.Middleware) []apiutil.Endpoint {
	for i := range endpoints {
		endpoints[i].Middleware = append(endpoints[i].Middleware, middleware...)
	}
	return endpoints
}

// newHealthAggregator starts the plain-HTTP /liveness and /readiness endpoints,
// as the other Calico components do. The check is deliberately trivial: the
// process is live from the start and ready once the API server is listening.
func newHealthAggregator(cfg *config.Config) *health.HealthAggregator {
	agg := health.NewHealthAggregator()
	agg.RegisterReporter(healthReporterName, &health.HealthReport{Live: true, Ready: true}, 0)
	agg.Report(healthReporterName, &health.HealthReport{Live: true, Ready: false})
	agg.ServeHTTP(cfg.HealthEnabled, cfg.HealthHost, cfg.HealthPort)
	return agg
}

func newGoldmaneBackend(cfg *config.Config) whiskerv1.FlowsBackend {
	logrus.Info("Using Goldmane upstream for flow data.")
	creds, err := client.ClientCredentials(cfg.TLSCertPath, cfg.TLSKeyPath, cfg.CACertPath)
	if err != nil {
		logrus.WithError(err).Fatal("Failed to create goldmane TLS credentials.")
	}

	gmCli, err := client.NewFlowsAPIClient(cfg.GoldmaneHost, grpc.WithTransportCredentials(creds))
	if err != nil {
		logrus.WithError(err).Fatal("Failed to create goldmane client.")
	}
	return goldmaneupstream.NewBackend(gmCli)
}
