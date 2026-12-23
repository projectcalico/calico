// Copyright (c) 2026 Tigera, Inc. All rights reserved.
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

package istio

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
)

// A signer transition moves istiod from the CA it signs with to the one the
// Istio CR asks for without breaking mTLS. A ztunnel learns roots only from the
// CA response it gets when it refreshes its workload certificate, at most one
// certificate TTL apart, so distributing a root and signing with it are two
// phases a full TTL apart, and so is signing with it and dropping the old root.
//
// The transition is recorded on the cacerts Secret so a restarted operator
// resumes in the same phase, and it is the same machine for every signer
// change: Istio's self-signed CA to the operator-managed one on upgrade, the
// operator-managed CA to a customer CA, and a customer CA root rotation.
const (
	// TransitionPhaseAnnotation holds the phase number, 1 to 4.
	TransitionPhaseAnnotation = "operator.tigera.io/istio-ca-transition-phase"
	// TransitionDeadlineAnnotation holds, in RFC 3339, when the clock phase
	// (2 or 4) ends. It is absent until istiod has rolled, which starts the clock.
	TransitionDeadlineAnnotation = "operator.tigera.io/istio-ca-transition-deadline"
	// TransitionFromAnnotation names the retiring roots and
	// TransitionToAnnotation the incoming ones, as sorted, comma-separated
	// SHA-256 fingerprints of their DER encodings; both are in root-cert.pem.
	TransitionFromAnnotation = "operator.tigera.io/istio-ca-transition-from"
	TransitionToAnnotation   = "operator.tigera.io/istio-ca-transition-to"
	// TransitionKeepAnnotation names, in the same form, the roots root-cert.pem
	// held beside the signer's when the transition started. A cacerts the
	// operator did not create may trust roots that still back certificates in
	// use, so they stay in the bundle until the transition ends.
	TransitionKeepAnnotation = "operator.tigera.io/istio-ca-transition-keep"
	// SignerRootsAnnotation names, in the same form, the roots the signer in
	// cacerts chains to. A trust anchor or a transition root that shares a
	// subject and key with one of them verifies the signer as well, so the
	// signer's own roots cannot be told apart from root-cert.pem alone.
	SignerRootsAnnotation = "operator.tigera.io/istio-ca-signer-roots"
	// ExtraRootsAnnotation names, in the same form, the roots supplied beside
	// the signer in its CA Secret. With the record, a bundle can be composed
	// again around the signer while that Secret cannot be read.
	ExtraRootsAnnotation = "operator.tigera.io/istio-ca-extra-roots"
	// TrustAnchorSecretRootsAnnotation maps, as JSON, each spec.trustAnchors
	// Secret to the fingerprints, in the same form, of the roots it put in
	// root-cert.pem, so a Secret that stops resolving keeps its own roots and
	// no other entry's.
	TrustAnchorSecretRootsAnnotation = "operator.tigera.io/istio-ca-trust-anchor-secret-roots"

	// ztunnelSecretTTLEnv is ztunnel's name for its workload certificate TTL.
	ztunnelSecretTTLEnv = "SECRET_TTL"

	transitionPhaseCount = 4
)

// TransitionPhase numbers the phases of a signer transition as the design does.
type TransitionPhase int

const (
	// TransitionNone: istiod signs with the desired CA and trusts no retiring root.
	TransitionNone TransitionPhase = iota
	// TransitionDistributeRoot: the retiring CA still signs and root-cert.pem
	// carries both roots; istiod is rolling to serve it.
	TransitionDistributeRoot
	// TransitionAwaitDistribution: istiod rolled; within one TTL every ztunnel
	// has refreshed and holds both roots.
	TransitionAwaitDistribution
	// TransitionSwitchSigner: the desired CA signs; both roots stay; istiod is rolling.
	TransitionSwitchSigner
	// TransitionAwaitExpiry: istiod rolled; within one more TTL no certificate
	// from the retiring CA is valid, and its root can go.
	TransitionAwaitExpiry
)

// String is the annotation value.
func (p TransitionPhase) String() string { return strconv.Itoa(int(p)) }

// Describe says what the phase waits for, for a status message. Clock phases
// take the deadline.
func (p TransitionPhase) Describe(deadline time.Time) string {
	switch p {
	case TransitionDistributeRoot:
		return "phase 1/4: adding the new root; waiting for istiod to roll out"
	case TransitionAwaitDistribution:
		return "phase 2/4: waiting until " + deadline.UTC().Format(time.RFC3339) + " for workload certificates to renew"
	case TransitionSwitchSigner:
		return "phase 3/4: signing with the new CA; waiting for istiod to roll out"
	case TransitionAwaitExpiry:
		return "phase 4/4: waiting until " + deadline.UTC().Format(time.RFC3339) + " to remove the old root"
	}
	return ""
}

// SignerTransition is a signer change in progress, as the renderer sees it.
// Configuration.LocalCA is the signer of the phase: the retiring CA in phases 1
// and 2, the desired one in 3 and 4. Retiring and Incoming are the roots of the
// two signers; both stay in root-cert.pem and both are published for peers
// until the transition ends. Kept stays in root-cert.pem too, but is not
// published: this cluster never signed with it, and it may be another
// cluster's root.
type SignerTransition struct {
	Phase    TransitionPhase
	Deadline time.Time
	Retiring []*x509.Certificate
	Incoming []*x509.Certificate
	Kept     []*x509.Certificate
}

// annotations records the transition on cacerts.
func (t *SignerTransition) annotations() map[string]string {
	if t == nil {
		return nil
	}
	a := map[string]string{
		TransitionPhaseAnnotation: t.Phase.String(),
		TransitionFromAnnotation:  Fingerprints(t.Retiring),
		TransitionToAnnotation:    Fingerprints(t.Incoming),
	}
	if !t.Deadline.IsZero() {
		a[TransitionDeadlineAnnotation] = t.Deadline.UTC().Format(time.RFC3339)
	}
	if len(t.Kept) > 0 {
		a[TransitionKeepAnnotation] = Fingerprints(t.Kept)
	}
	return a
}

// roots are the roots the transition adds beside the signer's own.
func (t *SignerTransition) roots() []*x509.Certificate {
	if t == nil {
		return nil
	}
	return append(append([]*x509.Certificate{}, t.Retiring...), t.Incoming...)
}

// bundleRoots are the roots the transition adds to root-cert.pem.
func (t *SignerTransition) bundleRoots() []*x509.Certificate {
	if t == nil {
		return nil
	}
	return append(t.roots(), t.Kept...)
}

// TransitionState is what the cacerts Secret records of a transition: the
// phase, its deadline once the clock runs, and the retiring and incoming roots
// resolved against root-cert.pem. A root the annotations name that is not in
// the bundle is dropped, so what comes back is always something istiod serves.
type TransitionState struct {
	Phase    TransitionPhase
	Deadline time.Time
	Retiring []*x509.Certificate
	Incoming []*x509.Certificate
	Kept     []*x509.Certificate
}

// ReadTransition decodes the transition recorded on cacerts. Anything that does
// not decode reads as no transition, which the step function then rebuilds
// from the content.
func ReadTransition(cacerts *corev1.Secret) TransitionState {
	var s TransitionState
	if cacerts == nil {
		return s
	}
	a := cacerts.Annotations
	phase, err := strconv.Atoi(a[TransitionPhaseAnnotation])
	if err != nil || phase < 1 || phase > transitionPhaseCount {
		return s
	}
	s.Phase = TransitionPhase(phase)
	if deadline, err := time.Parse(time.RFC3339, a[TransitionDeadlineAnnotation]); err == nil {
		s.Deadline = deadline
	}
	roots, _ := ParseCertificates(cacerts.Data[RootCertKey])
	s.Retiring = selectByFingerprint(roots, a[TransitionFromAnnotation])
	s.Incoming = selectByFingerprint(roots, a[TransitionToAnnotation])
	s.Kept = selectByFingerprint(roots, a[TransitionKeepAnnotation])
	return s
}

// SignerRoots are the roots of root-cert.pem that cacerts records as its
// signer's own. A cacerts that records none, or none still in the bundle,
// gives nil.
func SignerRoots(cacerts *corev1.Secret) []*x509.Certificate {
	if cacerts == nil {
		return nil
	}
	roots, _ := ParseCertificates(cacerts.Data[RootCertKey])
	return selectByFingerprint(roots, cacerts.Annotations[SignerRootsAnnotation])
}

// ExtraRoots are the roots of root-cert.pem that cacerts records as supplied
// with its signer's CA Secret. recorded is false for a cacerts that carries no
// record, where they cannot be told from the other roots in the bundle.
func ExtraRoots(cacerts *corev1.Secret) (extra []*x509.Certificate, recorded bool) {
	if cacerts == nil {
		return nil, false
	}
	fingerprints, recorded := cacerts.Annotations[ExtraRootsAnnotation]
	if !recorded {
		return nil, false
	}
	roots, _ := ParseCertificates(cacerts.Data[RootCertKey])
	return selectByFingerprint(roots, fingerprints), true
}

// TrustAnchorSecretRoots are the roots cacerts holds for each spec.trustAnchors
// Secret, by Secret name. A value that does not parse yields none.
func TrustAnchorSecretRoots(cacerts *corev1.Secret) map[string][]*x509.Certificate {
	if cacerts == nil || cacerts.Annotations[TrustAnchorSecretRootsAnnotation] == "" {
		return nil
	}
	var fingerprints map[string]string
	if err := json.Unmarshal([]byte(cacerts.Annotations[TrustAnchorSecretRootsAnnotation]), &fingerprints); err != nil {
		return nil
	}
	roots, _ := ParseCertificates(cacerts.Data[RootCertKey])
	out := map[string][]*x509.Certificate{}
	for name, fps := range fingerprints {
		if selected := selectByFingerprint(roots, fps); len(selected) > 0 {
			out[name] = selected
		}
	}
	return out
}

func anchorSecretRootsAnnotation(bySecret map[string][]*x509.Certificate) string {
	if len(bySecret) == 0 {
		return ""
	}
	fingerprints := make(map[string]string, len(bySecret))
	for name, roots := range bySecret {
		fingerprints[name] = Fingerprints(roots)
	}
	// encoding/json writes map keys sorted, so the value is stable across renders.
	out, _ := json.Marshal(fingerprints)
	return string(out)
}

// Transition is the recorded transition for the renderer, nil outside one.
// Rendering it leaves the phase and its clock where they are.
func (s TransitionState) Transition() *SignerTransition {
	if s.Phase == TransitionNone {
		return nil
	}
	return &SignerTransition{Phase: s.Phase, Deadline: s.Deadline, Retiring: s.Retiring, Incoming: s.Incoming, Kept: s.Kept}
}

// Roots are the roots a recorded transition publishes beside the signer's.
func (s TransitionState) Roots() []*x509.Certificate {
	return append(append([]*x509.Certificate{}, s.Retiring...), s.Incoming...)
}

// Fingerprint is the hex SHA-256 of the certificate's DER encoding.
func Fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// Fingerprints is the sorted, comma-separated fingerprints of the certificates.
func Fingerprints(certs []*x509.Certificate) string {
	fps := make([]string, 0, len(certs))
	for _, c := range certs {
		fps = append(fps, Fingerprint(c))
	}
	sort.Strings(fps)
	return strings.Join(fps, ",")
}

func selectByFingerprint(certs []*x509.Certificate, fingerprints string) []*x509.Certificate {
	if fingerprints == "" {
		return nil
	}
	wanted := map[string]bool{}
	for _, fp := range strings.Split(fingerprints, ",") {
		wanted[fp] = true
	}
	var out []*x509.Certificate
	for _, c := range certs {
		if wanted[Fingerprint(c)] {
			out = append(out, c)
		}
	}
	return out
}

// SignerTransitionWait is how long a transition waits after istiod rolls before
// it moves to the next phase. A proxy learns roots only when it refreshes its
// certificate, and the longest a mesh proxy holds one is 24h: waypoints and
// gateways request pilot-agent's default, and a ztunnel keeps the lifetime it
// started with until it restarts, whatever lifetime ztunnel is now set to.
const SignerTransitionWait = 24 * time.Hour

// TransitionInput is what one reconcile knows when it decides the phase.
type TransitionInput struct {
	// Current is the CA istiod signs with now and CurrentSource where it came
	// from. Nil on an install that has no CA yet.
	Current       *CA
	CurrentSource CASource
	// CurrentTrust is every root in the root-cert.pem istiod serves now.
	CurrentTrust []*x509.Certificate
	// Desired is the CA the Istio CR resolves to, validated, and DesiredSource
	// where it came from.
	Desired       *CA
	DesiredSource CASource
	// Recorded is what the cacerts Secret records of a transition in progress.
	Recorded TransitionState
	// Rolled is whether istiod serves the cacerts in the cluster.
	Rolled bool
	// Now is the clock and Wait how long each clock phase lasts.
	Now  time.Time
	Wait time.Duration
}

// TransitionStep is what one reconcile renders and when it has to look again.
type TransitionStep struct {
	// Signer is the CA to render as LocalCA, with its Source.
	Signer *CA
	Source CASource
	// Transition is the phase to record, nil outside a transition.
	Transition *SignerTransition
	// AwaitingRoll says the phase ends when istiod has rolled, which has to be
	// polled. RequeueAfter is the time left on a clock phase.
	AwaitingRoll bool
	RequeueAfter time.Duration
}

// StepSignerTransition decides what to render from the signer istiod runs with,
// the one the CR asks for and the phase cacerts records.
//
// A transition starts when the two signers' roots differ, and ends in the steady
// state as soon as they agree: a new intermediate under the same root needs no
// transition, and a transition whose destination turns out to be the current
// signer is simply over. In phases 1 and 2 nothing has switched yet, so a
// changed desired signer restarts from phase 1 for it. In phases 3 and 4 the
// retiring root may still back certificates in use, so a changed desired signer
// waits for the retirement to finish and its own transition starts right after.
func StepSignerTransition(in TransitionInput) TransitionStep {
	step := stepSignerTransition(in)
	if step.Transition != nil {
		step.Transition.Kept = keptRoots(in)
	}
	return step
}

// keptRoots are the roots root-cert.pem held beside the two signers' when the
// transition started. Once a transition is recorded, only the record counts:
// the bundle then holds the transition's own roots as well. A cacerts the
// operator renders holds no roots but those it is asked for, so only one it
// did not create has roots to keep.
func keptRoots(in TransitionInput) []*x509.Certificate {
	if in.Recorded.Phase != TransitionNone {
		return in.Recorded.Kept
	}
	if in.CurrentSource != CASourceUnmanaged {
		return nil
	}
	// The desired roots are kept too: the destination can change before the
	// transition ends, and the bundle trusted them before it started.
	signers := map[string]bool{}
	for _, c := range in.Current.Roots {
		signers[string(c.Raw)] = true
	}
	var kept []*x509.Certificate
	for _, c := range in.CurrentTrust {
		if !signers[string(c.Raw)] {
			signers[string(c.Raw)] = true
			kept = append(kept, c)
		}
	}
	return kept
}

func stepSignerTransition(in TransitionInput) TransitionStep {
	steady := TransitionStep{Signer: in.Desired, Source: in.DesiredSource}
	if in.Current == nil {
		return steady
	}
	same := sameRoots(in.Current.Roots, in.Desired.Roots)
	rec := in.Recorded

	switch rec.Phase {
	case TransitionDistributeRoot, TransitionAwaitDistribution:
		if same {
			if len(rec.Kept) > 0 {
				// Cancelled before the switch. Nothing new signed, but the kept
				// roots may still back certificates, so they get one lifetime.
				return awaitExpiry(in, in.Desired, in.DesiredSource, nil, in.Now.Add(in.Wait))
			}
			return steady
		}
		if !sameRoots(rec.Incoming, in.Desired.Roots) {
			return distributeRoot(in)
		}
		if !rec.Deadline.IsZero() {
			if in.Now.Before(rec.Deadline) {
				return awaitDistribution(in, rec.Deadline)
			}
			return switchSigner(in)
		}
		if in.Rolled {
			return awaitDistribution(in, in.Now.Add(in.Wait))
		}
		return distributeRoot(in)

	case TransitionSwitchSigner, TransitionAwaitExpiry:
		if len(rec.Retiring) == 0 && len(rec.Kept) == 0 {
			break
		}
		signer, source := in.Current, in.CurrentSource
		if same {
			signer, source = in.Desired, in.DesiredSource
		}
		if !rec.Deadline.IsZero() {
			if in.Now.Before(rec.Deadline) {
				return awaitExpiry(in, signer, source, rec.Retiring, rec.Deadline)
			}
			if same {
				return steady
			}
			return distributeRoot(in)
		}
		if in.Rolled {
			return awaitExpiry(in, signer, source, rec.Retiring, in.Now.Add(in.Wait))
		}
		return TransitionStep{
			Signer:       signer,
			Source:       source,
			Transition:   &SignerTransition{Phase: TransitionSwitchSigner, Retiring: rec.Retiring, Incoming: signer.Roots},
			AwaitingRoll: true,
		}
	}

	if same {
		return steady
	}
	return distributeRoot(in)
}

func distributeRoot(in TransitionInput) TransitionStep {
	return TransitionStep{
		Signer:       in.Current,
		Source:       in.CurrentSource,
		Transition:   &SignerTransition{Phase: TransitionDistributeRoot, Retiring: in.Current.Roots, Incoming: in.Desired.Roots},
		AwaitingRoll: true,
	}
}

func awaitDistribution(in TransitionInput, deadline time.Time) TransitionStep {
	return TransitionStep{
		Signer:       in.Current,
		Source:       in.CurrentSource,
		Transition:   &SignerTransition{Phase: TransitionAwaitDistribution, Deadline: deadline, Retiring: in.Current.Roots, Incoming: in.Desired.Roots},
		RequeueAfter: deadline.Sub(in.Now),
	}
}

func switchSigner(in TransitionInput) TransitionStep {
	return TransitionStep{
		Signer:       in.Desired,
		Source:       in.DesiredSource,
		Transition:   &SignerTransition{Phase: TransitionSwitchSigner, Retiring: in.Current.Roots, Incoming: in.Desired.Roots},
		AwaitingRoll: true,
	}
}

func awaitExpiry(in TransitionInput, signer *CA, source CASource, retiring []*x509.Certificate, deadline time.Time) TransitionStep {
	return TransitionStep{
		Signer:       signer,
		Source:       source,
		Transition:   &SignerTransition{Phase: TransitionAwaitExpiry, Deadline: deadline, Retiring: retiring, Incoming: signer.Roots},
		RequeueAfter: deadline.Sub(in.Now),
	}
}

// sameRoots reports whether the two sets hold the same certificates by DER.
func sameRoots(a, b []*x509.Certificate) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	set := map[string]bool{}
	for _, c := range a {
		set[string(c.Raw)] = true
	}
	for _, c := range b {
		if !set[string(c.Raw)] {
			return false
		}
	}
	other := map[string]bool{}
	for _, c := range b {
		other[string(c.Raw)] = true
	}
	for _, c := range a {
		if !other[string(c.Raw)] {
			return false
		}
	}
	return true
}
