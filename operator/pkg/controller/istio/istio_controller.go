// Copyright (c) 2025-2026 Tigera, Inc. All rights reserved.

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
	"context"
	"crypto/x509"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/elastic/cloud-on-k8s/v2/pkg/utils/stringsutil"
	"github.com/go-logr/logr"
	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/projectcalico/api/pkg/lib/numorstring"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrl "sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	operatorv1 "github.com/projectcalico/calico/operator/api/v1"
	"github.com/projectcalico/calico/operator/pkg/controller"
	"github.com/projectcalico/calico/operator/pkg/controller/options"
	"github.com/projectcalico/calico/operator/pkg/controller/status"
	"github.com/projectcalico/calico/operator/pkg/controller/utils"
	"github.com/projectcalico/calico/operator/pkg/controller/utils/imageset"
	"github.com/projectcalico/calico/operator/pkg/ctrlruntime"
	"github.com/projectcalico/calico/operator/pkg/extensions"
	"github.com/projectcalico/calico/operator/pkg/render"
	"github.com/projectcalico/calico/operator/pkg/render/gatewayapi"
	"github.com/projectcalico/calico/operator/pkg/render/istio"
)

const IstioName = "istio"

// fieldOwner names this controller's FelixConfiguration writes in managed fields.
const fieldOwner = "operator.tigera.io/istio"

const dataPlaneHoldWarningKey = "istio-data-plane-hold"

const extensionRootsWarningKey = "istio-extension-trust-roots"

const trustRollHoldWarningKey = "istio-trust-roll-hold"

var (
	// blank assignment to verify that ReconcileIstio implements reconcile.Reconciler
	_ reconcile.Reconciler = &ReconcileIstio{}

	log = logf.Log.WithName("controller_istio")
)

// Add creates a new Istio Controller and adds it to the Manager. The Manager will set fields on the Controller
// and Start it when the Manager is Started.
//
// Start Watches within the Add function for any resources that this controller creates or monitors. This will trigger
// calls to Reconcile() when an instance of one of the watched resources is modified.
func Add(mgr manager.Manager, opts options.ControllerOptions) error {
	r := newReconciler(mgr, opts)

	c, err := ctrlruntime.NewController("istio-controller", mgr, ctrl.Options{Reconciler: r})
	if err != nil {
		return fmt.Errorf("failed to create istio-controller: %w", err)
	}
	return addWatches(c, r)
}

func addWatches(c ctrlruntime.Controller, r *ReconcileIstio) error {
	// Watch for changes to TigeraStatus.
	err := utils.AddTigeraStatusWatch(c, IstioName)
	if err != nil {
		return fmt.Errorf("istio-controller failed to watch calico Tigerastatus: %w", err)
	}

	// Watch for changes to primary resource Istio
	err = c.WatchObject(&operatorv1.Istio{}, &handler.EnqueueRequestForObject{})
	if err != nil {
		return fmt.Errorf("istio-controller failed to watch primary resource: %v", err)
	}

	if err = utils.AddInstallationWatch(c); err != nil {
		return fmt.Errorf("istio-controller failed to watch Installation resource: %v", err)
	}

	err = c.WatchObject(&v3.FelixConfiguration{}, &handler.EnqueueRequestForObject{})
	if err != nil {
		return fmt.Errorf("istio-controller failed to watch FelixConfiguration resource: %w", err)
	}

	err = c.WatchObject(&v3.ClusterInformation{}, &handler.EnqueueRequestForObject{})
	if err != nil {
		return fmt.Errorf("istio-controller failed to watch ClusterInformation resource: %w", err)
	}

	// The CA and trust anchor Secrets the Istio CR names, and the operator-managed CA.
	if err = c.WatchObject(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(r.enqueueForReferencedSecret)); err != nil {
		return fmt.Errorf("istio-controller failed to watch Secrets in the operator namespace: %w", err)
	}
	for _, name := range []string{istio.CACertsSecretName, istio.IstioSelfSignedCASecretName} {
		if err = utils.AddSecretsWatch(c, name, istio.IstioNamespace); err != nil {
			return fmt.Errorf("istio-controller failed to watch Secret %s/%s: %w", istio.IstioNamespace, name, err)
		}
	}
	if err = utils.AddConfigMapWatch(c, istio.TrustExportConfigMapName, istio.IstioNamespace, &handler.EnqueueRequestForObject{}); err != nil {
		return fmt.Errorf("istio-controller failed to watch ConfigMap %s/%s: %w", istio.IstioNamespace, istio.TrustExportConfigMapName, err)
	}
	// The data plane, a CA signer transition and a ztunnel trust roll wait for
	// istiod to finish its rollout.
	if err = c.WatchObject(&appsv1.Deployment{}, &handler.EnqueueRequestForObject{}, istiodRolloutPredicate()); err != nil {
		return fmt.Errorf("istio-controller failed to watch Deployment %s/%s: %w", istio.IstioNamespace, istio.IstioIstiodDeploymentName, err)
	}
	// A ztunnel the user deletes or stops telling the operator to ignore is owed
	// its trust roll and the data plane update at once.
	if err = c.WatchObject(&appsv1.DaemonSet{}, &handler.EnqueueRequestForObject{}, ztunnelPredicate()); err != nil {
		return fmt.Errorf("istio-controller failed to watch DaemonSet %s/%s: %w", istio.IstioNamespace, istio.IstioZTunnelDaemonSetName, err)
	}

	if err = utils.AddPeriodicReconcile(c, utils.PeriodicReconcileTime, &handler.EnqueueRequestForObject{}); err != nil {
		return fmt.Errorf("istio-controller failed to create periodic reconcile watch: %w", err)
	}

	if err = r.ext.Istio().Watches(c); err != nil {
		return fmt.Errorf("istio-controller failed to add the extension watches: %w", err)
	}

	return nil
}

// newReconciler returns a new reconcile.Reconciler
func newReconciler(mgr manager.Manager, opts options.ControllerOptions) *ReconcileIstio {
	r := NewReconciler(ReconcilerOptions{
		Client:   mgr.GetClient(),
		Scheme:   mgr.GetScheme(),
		Status:   status.New(mgr.GetClient(), "istio", opts.KubernetesVersion),
		Provider: opts.DetectedProvider,
		Ext:      opts.Extensions,
	})

	r.status.Run(opts.ShutdownContext)
	return r
}

// ReconcilerOptions is what the Istio reconciler needs to run.
type ReconcilerOptions struct {
	Client   client.Client
	Scheme   *runtime.Scheme
	Status   status.StatusManager
	Provider operatorv1.Provider
	Ext      extensions.Extensions
}

// NewReconciler returns an Istio reconciler a caller can drive without a manager.
func NewReconciler(o ReconcilerOptions) *ReconcileIstio {
	return &ReconcileIstio{
		Client:   o.Client,
		scheme:   o.Scheme,
		status:   o.Status,
		provider: o.Provider,
		ext:      o.Ext,
		now:      time.Now,
	}
}

// ReconcileIstio reconciles a Istio object
type ReconcileIstio struct {
	client.Client
	scheme   *runtime.Scheme
	status   status.StatusManager
	provider operatorv1.Provider
	ext      extensions.Extensions
	// now is the clock the CA signer transition runs on; nil means time.Now.
	now func() time.Time
}

func (r *ReconcileIstio) Reconcile(ctx context.Context, request reconcile.Request) (reconcile.Result, error) {
	reqLogger := log.WithValues("Request.Namespace", request.Namespace, "Request.Name", request.Name)
	reqLogger.V(1).Info("Reconciling Istio")

	// Get the Istio CR.
	instance := &operatorv1.Istio{}
	err := r.Get(ctx, utils.DefaultInstanceKey, instance)
	if err != nil {
		if errors.IsNotFound(err) {
			reqLogger.V(1).Info("Istio object not found")
			r.status.OnCRNotFound()
			return reconcile.Result{}, nil
		}
		r.status.SetDegraded(operatorv1.ResourceReadError,
			fmt.Sprintf("Error querying for Istio CR: failed to get Istio %q", utils.DefaultInstanceKey),
			err,
			reqLogger,
		)
		return reconcile.Result{}, err
	}

	// Before the finalizer handling, so the status of a deleting CR is reported
	// after an operator restart too.
	r.status.OnCRFound()

	if res, err, finished := r.maintainFinalizer(ctx, instance, reqLogger); err != nil || finished {
		return res, err
	}

	// SetMetaData in the TigeraStatus such as observedGenerations.
	defer r.status.SetMetaData(&instance.ObjectMeta)

	// Changes for updating Istio status conditions.
	if request.Name == IstioName && request.Namespace == "" {
		ts := &operatorv1.TigeraStatus{}
		err := r.Get(ctx, types.NamespacedName{Name: IstioName}, ts)
		if err != nil {
			return reconcile.Result{}, err
		}
		instance.Status.Conditions = status.UpdateStatusCondition(instance.Status.Conditions, ts.Status.Conditions)
		if err := r.Status().Update(ctx, instance); err != nil {
			log.WithValues("reason", err).Info("Failed to update Istio status conditions.")
			return reconcile.Result{}, err
		}
	}

	// The CRD schema defaults these fields. Defaulting in memory as well covers a cluster
	// whose CRDs the operator doesn't manage.
	updateDefaults(instance)

	// The CRD schema rejects these values. Validating here as well covers a cluster whose
	// CRDs the operator doesn't manage, and a value stored before the schema validated it.
	if err := validateIstio(instance); err != nil {
		r.status.SetDegraded(operatorv1.ResourceValidationError, "Invalid Istio resource", err, reqLogger)
		return reconcile.Result{}, nil
	}

	// Get the Installation, for k8s provider info.
	installationSpec, err := utils.GetComputedInstallationSpec(ctx, r)
	if err != nil {
		if errors.IsNotFound(err) {
			r.status.SetDegraded(operatorv1.ResourceNotFound, "Installation not found", err, reqLogger)
			return reconcile.Result{}, nil
		}
		r.status.SetDegraded(operatorv1.ResourceReadError, "Error querying installation", err, reqLogger)
		return reconcile.Result{}, err
	}

	pullSecrets, err := utils.GetInstallationPullSecrets(installationSpec, r)
	if err != nil {
		r.status.SetDegraded(operatorv1.ResourceReadError, "Error retrieving pull secrets", err, reqLogger)
		return reconcile.Result{}, err
	}

	clusterInfo, err := utils.FetchClusterInformation(ctx, r.Client)
	if err != nil {
		if errors.IsNotFound(err) {
			r.status.SetDegraded(operatorv1.ResourceNotFound,
				fmt.Sprintf("ClusterInformation %q not found; its clusterGUID is the Istio cluster ID", utils.DefaultInstanceKey.Name),
				err, reqLogger)
			return reconcile.Result{RequeueAfter: utils.StandardRetry}, nil
		}
		r.status.SetDegraded(operatorv1.ResourceReadError, "Error querying ClusterInformation", err, reqLogger)
		return reconcile.Result{}, err
	}
	clusterID := clusterInfo.Spec.ClusterGUID
	if err := validateClusterGUID(clusterID); err != nil {
		r.status.SetDegraded(operatorv1.ResourceValidationError,
			fmt.Sprintf("ClusterInformation %q cannot be used to set this cluster name in Istio: %v", utils.DefaultInstanceKey.Name, err),
			nil, reqLogger)
		return reconcile.Result{}, nil
	}

	// Get the Kubernetes Gateway API CRDs.
	essentialCRDs, optionalCRDs, err := gatewayapi.K8SGatewayAPICRDs(installationSpec.KubernetesProvider, r.scheme)
	if err != nil {
		r.status.SetDegraded(operatorv1.ResourceReadError, "Error rendering gateway API CRDs", err, log)
		return reconcile.Result{}, err
	}

	// Check CRDs are present and only create it if not
	handler := utils.NewComponentHandler(log, r, r.scheme, nil)
	handler.SetCreateOnly()
	err = handler.CreateOrUpdateOrDelete(ctx, render.NewCreationPassthrough(essentialCRDs...), nil)
	if err != nil && !errors.IsAlreadyExists(err) {
		r.status.SetDegraded(operatorv1.ResourceCreateError, "Error creating gateway API CRDs", err, log)
		return reconcile.Result{}, err
	}
	err = handler.CreateOrUpdateOrDelete(ctx, render.NewCreationPassthrough(optionalCRDs...), nil)
	if err != nil && !errors.IsAlreadyExists(err) {
		reqLogger.Info("Could not render all optional gateway API CRDs", "err", err)
	}

	live, err := r.liveWorkloads(ctx)
	if err != nil {
		r.status.SetDegraded(operatorv1.ResourceReadError, "Error reading the Istio workloads", err, reqLogger)
		return reconcile.Result{}, err
	}

	trust, err := r.resolveTrust(ctx, installationSpec, instance)
	if err != nil {
		r.status.SetDegraded(operatorv1.ResourceReadError, "Error reading the Istio certificate authority and trust anchors", err, reqLogger)
		return reconcile.Result{}, err
	}

	if trust.notice != "" {
		r.status.SetWarning(caWarningKey, trust.notice)
	} else {
		r.status.ClearWarning(caWarningKey)
	}

	ci := controller.Inputs{
		RenderInputs: render.Inputs{Installation: installationSpec},
		Client:       r.Client,
		Status:       r.status,
	}
	var partials []error
	ci, err = r.ext.Istio().ExtendInputs(ctx, ci)
	if extensions.IsPartial(err) {
		partials, err = append(partials, err), nil
	}
	if err != nil {
		r.degradeForExtension(err, operatorv1.ResourceCreateError, "Error preparing Istio extension", reqLogger)
		return reconcile.Result{}, err
	}

	extensionRoots, err := r.ext.Istio().TrustRoots(ctx, ci, instance)
	if extensions.IsPartial(err) {
		partials, err = append(partials, err), nil
	}
	if err != nil {
		r.degradeForExtension(err, operatorv1.ResourceReadError, "Error reading the Istio extension's trust roots", reqLogger)
		return reconcile.Result{}, err
	}
	extensionRoots, rejected := caCertificates(extensionRoots)
	if rejected > 0 {
		partials = append(partials, extensions.Partialf(operatorv1.ResourceValidationError,
			"the Istio extension returned %d trust roots that are not CA certificates; they are not trusted", rejected))
	}

	if trust.userCACerts && len(extensionRoots) > 0 {
		r.status.SetWarning(extensionRootsWarningKey, fmt.Sprintf("Secret %s/%s was not created by the operator, so the trust roots the extension adds do not apply. %s",
			istio.IstioNamespace, istio.CACertsSecretName, handOverCACerts()))
	} else {
		r.status.ClearWarning(extensionRootsWarningKey)
	}

	// Render resources for Istio support
	istioCfg := &istio.Configuration{
		Installation:      installationSpec,
		PullSecrets:       pullSecrets,
		Istio:             instance,
		IstioNamespace:    istio.IstioNamespace,
		Scheme:            r.scheme,
		ClusterID:         clusterID,
		Live:              live,
		LocalCA:           trust.localCA,
		CASource:          trust.source,
		Transition:        trust.transition,
		AdditionalRoots:   append(slices.Clip(trust.additional), extensionRoots...),
		AnchorSecretRoots: trust.anchorSecretRoots,
		OwnRoots:          trust.ownRoots,
		CurrentCACerts:    trust.current,
		CACertsIgnored:    trust.current != nil && utils.IgnoreObject(trust.current),
	}
	istioComponentCRDs, istioComponent, err := istio.Istio(istioCfg)
	if err != nil {
		r.status.SetDegraded(operatorv1.ResourceReadError, "Error initializing Istio components", err, reqLogger)
		return reconcile.Result{}, err
	}

	// Apply the image set
	if err = imageset.ApplyImageSet(ctx, r.Client, istioComponent); err != nil {
		r.status.SetDegraded(operatorv1.ResourceReadError, "Error with ImageSet", err, reqLogger)
		return reconcile.Result{}, err
	}

	// Unlike the Gateway API CRDs, which other implementations may share, the
	// Istio CRDs belong to the Istio the operator runs. Istio requires them to be
	// upgraded before istiod, so they are updated, not only created.
	err = utils.NewComponentHandler(log, r, r.scheme, nil).CreateOrUpdateOrDelete(ctx, istioComponentCRDs, nil)
	if err != nil {
		r.status.SetDegraded(operatorv1.ResourceCreateError, "Error rendering Calico Istio CRDs", err, log)
		return reconcile.Result{}, err
	}

	// Deploy Istio components, passing the Istio CR for the owner this time.
	modifier := utils.WithModifier(func(c render.Component) render.Component {
		return r.ext.Istio().Modify(c, ci.RenderInputs)
	})
	err = utils.NewComponentHandler(log, r, r.scheme, instance, modifier).CreateOrUpdateOrDelete(ctx, istioComponent, r.status)
	if err != nil {
		r.status.SetDegraded(operatorv1.ResourceCreateError, "Error rendering Calico Istio resources", err, log)
		return reconcile.Result{}, err
	}

	// A held data plane leaves nothing unavailable, so without the warning
	// an istiod rollout that never finishes would hold it unseen.
	if hold := istioComponent.DataPlaneHold(); hold != "" {
		reqLogger.Info(hold)
		r.status.SetWarning(dataPlaneHoldWarningKey, hold)
	} else {
		r.status.ClearWarning(dataPlaneHoldWarningKey)
	}
	if hold := istioComponent.TrustRollHold(); hold != "" {
		reqLogger.Info(hold)
		r.status.SetWarning(trustRollHoldWarningKey, hold)
	} else {
		r.status.ClearWarning(trustRollHoldWarningKey)
	}

	_, err = utils.PatchFelixConfiguration(ctx, r.Client, fieldOwner, func(fc *v3.FelixConfiguration) (bool, error) {
		return r.setIstioFelixConfiguration(ctx, instance, fc, false)
	})
	if err != nil {
		r.status.SetDegraded(operatorv1.ResourceCreateError, "Error patching felix configuration with Istio settings", err, log)
		return reconcile.Result{}, err
	}

	outdated, err := outdatedGatewayAPICRDs(ctx, r.Client)
	if err != nil {
		r.status.SetDegraded(operatorv1.ResourceReadError, "Error reading Gateway API CRDs", err, reqLogger)
		return reconcile.Result{}, err
	}
	if len(outdated) > 0 {
		r.status.SetWarning(gatewayAPIWarningKey, gatewayAPIWarning(outdated))
	} else {
		r.status.ClearWarning(gatewayAPIWarningKey)
	}

	// A CA signer transition in progress sets when it next has to be looked at:
	// to see istiod roll, or for a phase deadline.
	result := reconcile.Result{RequeueAfter: trust.requeueAfter}

	// Invalid CA or trust anchor input, and input the extension left out, are
	// excluded, not fatal: the rest rendered, and the watches reconcile again
	// once the input is fixed. They share one Degraded condition, so both are
	// reported together rather than one hiding the other.
	if len(trust.problems) > 0 || len(partials) > 0 {
		reason := operatorv1.ResourceValidationError
		var messages []string
		if len(trust.problems) > 0 {
			messages = append(messages, "Istio certificate authority or trust anchors need attention: "+strings.Join(trust.problems, "; "))
		} else {
			reason, _ = extensions.DegradedReason(partials[0])
		}
		for _, p := range partials {
			messages = append(messages, p.Error())
			// No watch fires when an input the extension failed to read becomes
			// readable again. Invalid input is fixed by a change the watches see.
			if partialReason, _ := extensions.DegradedReason(p); partialReason != operatorv1.ResourceValidationError {
				if result.RequeueAfter == 0 || result.RequeueAfter > utils.StandardRetry {
					result.RequeueAfter = utils.StandardRetry
				}
			}
		}
		r.status.SetDegraded(reason, strings.Join(messages, "; "), nil, reqLogger)
		return result, nil
	}

	// Clear the degraded bit if we've reached this far.
	r.status.ClearDegraded()

	return result, nil
}

func (r *ReconcileIstio) degradeForExtension(err error, reason operatorv1.TigeraStatusReason, msg string, reqLogger logr.Logger) {
	if typed, ok := extensions.DegradedReason(err); ok {
		r.status.SetDegraded(typed, err.Error(), nil, reqLogger)
		return
	}
	r.status.SetDegraded(reason, msg, err, reqLogger)
}

// caCertificates drops what cannot be a trust root and counts it. Istio
// trusts whatever is in the bundle, so a leaf certificate there would be
// trusted as an issuer by anything that ignores basic constraints.
func caCertificates(certs []*x509.Certificate) (cas []*x509.Certificate, rejected int) {
	for _, c := range certs {
		if c == nil || !c.BasicConstraintsValid || !c.IsCA {
			rejected++
			continue
		}
		cas = append(cas, c)
	}
	return cas, rejected
}

// istiodRolloutPredicate passes status updates too, because an istiod rollout
// completes without a change to the Deployment's generation.
func istiodRolloutPredicate() predicate.Predicate {
	return predicate.And(
		predicate.NewPredicateFuncs(func(o client.Object) bool {
			return o.GetName() == istio.IstioIstiodDeploymentName && o.GetNamespace() == istio.IstioNamespace
		}),
		predicate.ResourceVersionChangedPredicate{},
	)
}

// ztunnelPredicate leaves status updates out: nothing waits on a ztunnel
// rollout, and every pod of one changes the status.
func ztunnelPredicate() predicate.Predicate {
	return predicate.And(
		predicate.NewPredicateFuncs(func(o client.Object) bool {
			return o.GetName() == istio.IstioZTunnelDaemonSetName && o.GetNamespace() == istio.IstioNamespace
		}),
		predicate.Or(predicate.GenerationChangedPredicate{}, predicate.AnnotationChangedPredicate{}),
	)
}

// liveWorkloads reads the workloads a rollout waits on. An istiod the user told
// the operator to ignore never gets the new image, so it is marked: waiting on
// it would hold the data plane forever. A missing istiod is not ignored: the
// operator creates it, and the data plane waits for its rollout.
func (r *ReconcileIstio) liveWorkloads(ctx context.Context) (*istio.LiveWorkloads, error) {
	live := &istio.LiveWorkloads{}
	istiod := &appsv1.Deployment{}
	if err := r.Get(ctx, types.NamespacedName{Name: istio.IstioIstiodDeploymentName, Namespace: istio.IstioNamespace}, istiod); err == nil {
		live.Istiod = istiod
		live.IstiodIgnored = utils.IgnoreObject(istiod)
	} else if !errors.IsNotFound(err) {
		return nil, err
	}
	var err error
	if live.CNI, err = r.getDaemonSet(ctx, istio.IstioCNIDaemonSetName); err != nil {
		return nil, err
	}
	if live.ZTunnel, err = r.getDaemonSet(ctx, istio.IstioZTunnelDaemonSetName); err != nil {
		return nil, err
	}
	live.ZTunnelIgnored = live.ZTunnel != nil && utils.IgnoreObject(live.ZTunnel)
	return live, nil
}

func (r *ReconcileIstio) getDaemonSet(ctx context.Context, name string) (*appsv1.DaemonSet, error) {
	ds := &appsv1.DaemonSet{}
	if err := r.Get(ctx, types.NamespacedName{Name: name, Namespace: istio.IstioNamespace}, ds); err != nil {
		if errors.IsNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return ds, nil
}

func updateDefaults(istio *operatorv1.Istio) {
	if istio.Spec.DSCPMark == nil {
		dscpMark := numorstring.DSCPFromInt(23)
		istio.Spec.DSCPMark = &dscpMark
	}
}

func validateIstio(istio *operatorv1.Istio) error {
	if err := istio.Spec.DSCPMark.Validate(); err != nil {
		return fmt.Errorf("spec.dscpMark %q is invalid: %w", istio.Spec.DSCPMark.String(), err)
	}
	// Unmarked traffic carries DSCP 0, so Istio CNI cannot tell it from traffic that Felix marked.
	if istio.Spec.DSCPMark.ToUint8() == 0 {
		return fmt.Errorf("spec.dscpMark %q is invalid: the mark must not be 0", istio.Spec.DSCPMark.String())
	}
	return nil
}

const clusterGUIDMaxLength = 233

// clusterGUIDPattern is what Istio accepts for a cluster ID.
var clusterGUIDPattern = regexp.MustCompile(`^[a-z0-9]([-.a-z0-9]*[a-z0-9])?$`)

func validateClusterGUID(guid string) error {
	if guid == "" {
		return fmt.Errorf("clusterGUID is empty")
	}
	if len(guid) > clusterGUIDMaxLength {
		return fmt.Errorf("clusterGUID is %d characters long, the maximum is %d", len(guid), clusterGUIDMaxLength)
	}
	if !clusterGUIDPattern.MatchString(guid) {
		return fmt.Errorf("clusterGUID %q must match %s", guid, clusterGUIDPattern)
	}
	return nil
}

func (r *ReconcileIstio) setIstioFelixConfiguration(ctx context.Context, instance *operatorv1.Istio, fc *v3.FelixConfiguration, remove bool) (bool, error) {
	ambientChanged, err := r.configureIstioAmbientMode(fc, remove)
	if err != nil {
		return false, err
	}
	dscpChanged, err := r.configureIstioDSCPMark(instance, fc, remove)
	if err != nil {
		return false, err
	}
	policySyncChanged, err := r.configurePolicySyncPathPrefix(ctx, instance, fc, remove)
	if err != nil {
		return false, err
	}
	return ambientChanged || dscpChanged || policySyncChanged, nil
}

func (r *ReconcileIstio) configureIstioAmbientMode(fc *v3.FelixConfiguration, remove bool) (bool, error) {
	var annotationMode *string
	if fc.Annotations[istio.IstioOperatorAnnotationMode] != "" {
		value := fc.Annotations[istio.IstioOperatorAnnotationMode]
		annotationMode = &value
	}

	// If the annotation does not match the spec value (ignoring both nil), it indicates a misconfiguration.
	match := annotationMode == nil && fc.Spec.IstioAmbientMode == nil ||
		annotationMode != nil && fc.Spec.IstioAmbientMode != nil && *annotationMode == string(*fc.Spec.IstioAmbientMode)

	if !match {
		return false, fmt.Errorf("felixconfig IstioAmbientMode modified by user")
	}

	if remove {
		if annotationMode == nil && fc.Spec.IstioAmbientMode == nil {
			return false, nil
		}
		delete(fc.Annotations, istio.IstioOperatorAnnotationMode)
		fc.Spec.IstioAmbientMode = nil
		return true, nil
	}

	istioModeDesired := v3.IstioAmbientModeEnabled
	if fc.Spec.IstioAmbientMode != nil && *fc.Spec.IstioAmbientMode == istioModeDesired &&
		annotationMode != nil && *annotationMode == string(istioModeDesired) {
		return false, nil
	}
	fc.Spec.IstioAmbientMode = &istioModeDesired
	if fc.Annotations == nil {
		fc.Annotations = make(map[string]string)
	}
	fc.Annotations[istio.IstioOperatorAnnotationMode] = string(istioModeDesired)
	return true, nil
}

func (r *ReconcileIstio) configureIstioDSCPMark(instance *operatorv1.Istio, fc *v3.FelixConfiguration, remove bool) (bool, error) {
	var annotationDSCP *numorstring.DSCP
	if fc.Annotations[istio.IstioOperatorAnnotationDSCP] != "" {
		// Parsed as 8 bits, not 6: an operator that did not validate the Istio resource could write
		// a mark above 63 here, and that value must still be recognised as the operator's own so
		// that a valid one can replace it.
		value, err := strconv.ParseUint(fc.Annotations[istio.IstioOperatorAnnotationDSCP], 10, 8)
		if err != nil {
			return false, fmt.Errorf("felixconfig annotation %s is not a DSCP mark: %w", istio.IstioOperatorAnnotationDSCP, err)
		}
		dscp := numorstring.DSCPFromInt(uint8(value))
		annotationDSCP = &dscp
	}

	// Return an error if it appears that FelixConfiguration has been modified out of band.
	match := annotationDSCP == nil && fc.Spec.IstioDSCPMark == nil ||
		annotationDSCP != nil && fc.Spec.IstioDSCPMark != nil && annotationDSCP.ToUint8() == fc.Spec.IstioDSCPMark.ToUint8()

	if !match {
		return false, fmt.Errorf("felixconfig IstioDSCPMark modified by user")
	}

	if remove || instance.Spec.DSCPMark == nil {
		if annotationDSCP == nil && fc.Spec.IstioDSCPMark == nil {
			return false, nil
		}
		delete(fc.Annotations, istio.IstioOperatorAnnotationDSCP)
		fc.Spec.IstioDSCPMark = nil
		return true, nil
	}

	istioDSCPMarkDesired := *instance.Spec.DSCPMark
	if fc.Spec.IstioDSCPMark != nil && annotationDSCP != nil &&
		fc.Spec.IstioDSCPMark.ToUint8() == istioDSCPMarkDesired.ToUint8() &&
		annotationDSCP.ToUint8() == istioDSCPMarkDesired.ToUint8() {
		return false, nil
	}
	fc.Spec.IstioDSCPMark = &istioDSCPMarkDesired
	if fc.Annotations == nil {
		fc.Annotations = make(map[string]string)
	}
	fc.Annotations[istio.IstioOperatorAnnotationDSCP] = strconv.FormatUint(uint64(istioDSCPMarkDesired.ToUint8()), 10)
	return true, nil
}

// configurePolicySyncPathPrefix reconciles FelixConfiguration.policySyncPathPrefix.
// Only features an extension adds use the socket, so the extension decides whether it's needed.
func (r *ReconcileIstio) configurePolicySyncPathPrefix(ctx context.Context, instance *operatorv1.Istio, fc *v3.FelixConfiguration, remove bool) (bool, error) {
	// An Istio CR being removed configures nothing, so it can't be why the socket is needed.
	active := instance
	if remove {
		active = nil
	}

	needed, err := r.ext.Istio().PolicySyncRequired(ctx, r.Client, active)
	if err != nil {
		return false, err
	}

	desired := utils.DesiredPolicySyncPathPrefix(fc.Spec.PolicySyncPathPrefix, needed)
	if fc.Spec.PolicySyncPathPrefix == desired {
		return false, nil
	}
	fc.Spec.PolicySyncPathPrefix = desired
	return true, nil
}

func (r *ReconcileIstio) maintainFinalizer(ctx context.Context, instance *operatorv1.Istio, reqLogger logr.Logger) (res reconcile.Result, err error, finalized bool) {
	// Executing clean up on finalizing
	if !instance.DeletionTimestamp.IsZero() {
		if _, err = utils.PatchFelixConfiguration(ctx, r.Client, fieldOwner, func(fc *v3.FelixConfiguration) (bool, error) {
			return r.setIstioFelixConfiguration(ctx, instance, fc, true)
		}); err != nil {
			r.status.SetDegraded(operatorv1.ResourceReadError, "Error cleaning up felix configuration", err, reqLogger)
			return
		}
		patchFrom := client.MergeFrom(instance.DeepCopy())
		instance.Finalizers = stringsutil.RemoveStringInSlice(istio.IstioFinalizer, instance.Finalizers)
		if err = r.Patch(ctx, instance, patchFrom); err != nil {
			r.status.SetDegraded(operatorv1.ResourceReadError, "Error removing finalizer on Istio", err, reqLogger)
			return
		}

		r.status.ClearDegraded()
		return res, nil, true
	}

	if !stringsutil.StringInSlice(istio.IstioFinalizer, instance.Finalizers) {
		patchFrom := client.MergeFrom(instance.DeepCopy())
		instance.Finalizers = append(instance.Finalizers, istio.IstioFinalizer)
		if err = r.Patch(ctx, instance, patchFrom); err != nil {
			r.status.SetDegraded(operatorv1.ResourceReadError, "Error setting finalizer on Istio", err, reqLogger)
			return
		}
	}

	return
}
