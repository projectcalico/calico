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

package node

import (
	"context"
	"maps"
	"net"
	"slices"
	"time"

	api "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	"github.com/sirupsen/logrus"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/cache"

	"github.com/projectcalico/calico/kube-controllers/pkg/controllers/utils"
	"github.com/projectcalico/calico/libcalico-go/lib/apis/internalapi"
	bapi "github.com/projectcalico/calico/libcalico-go/lib/backend/api"
	"github.com/projectcalico/calico/libcalico-go/lib/backend/model"
	client "github.com/projectcalico/calico/libcalico-go/lib/clientv3"
	cerrors "github.com/projectcalico/calico/libcalico-go/lib/errors"
	"github.com/projectcalico/calico/libcalico-go/lib/options"
	"github.com/projectcalico/calico/libcalico-go/lib/set"
)

const (
	// hostNetworkLabel is the namespace label that OpenShift network policies use to
	// select traffic from the nodes. OVN-Kubernetes treats node traffic as part of the
	// openshift-host-network namespace, which carries this label.
	hostNetworkLabel = "policy-group.network.openshift.io/host-network"

	hostNetworkSetName = "calico-node-addresses"

	hostNetworkSetRetryInterval = 30 * time.Second
)

// hostNetworkSetController keeps a NetworkSet of every node's addresses in each namespace
// that carries hostNetworkLabel. The set inherits the namespace's labels, so policy peers
// that select the namespace also match traffic from the nodes.
type hostNetworkSetController struct {
	client client.Interface

	syncStatus bapi.SyncStatus
	nodeCache  map[string]*internalapi.Node
	namespaces set.Set[string]
	// written lets node updates that change no address skip the API.
	written map[string][]string
	// fullSyncPending makes the next sync re-read every set, which repairs edits made
	// outside kube-controllers.
	fullSyncPending bool
	// cleanupPending makes the next sync list every NetworkSet, to find sets in namespaces
	// that lost the label.
	cleanupPending bool

	updates  chan any
	syncChan chan any
}

type namespaceUpdate struct {
	name     string
	labelled bool
}

func NewHostNetworkSetController(c client.Interface) *hostNetworkSetController {
	return &hostNetworkSetController{
		client:     c,
		nodeCache:  make(map[string]*internalapi.Node),
		namespaces: set.New[string](),
		written:    make(map[string][]string),
		updates:    make(chan any, utils.BatchUpdateSize),
		syncChan:   make(chan any, 1),
	}
}

func (c *hostNetworkSetController) RegisterWith(f *utils.DataFeed, namespaceInformer cache.SharedIndexInformer) error {
	f.RegisterForNotification(model.ResourceKey{}, c.onUpdate)
	f.RegisterForSyncStatus(c.onStatusUpdate)

	_, err := namespaceInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			if ns, ok := obj.(*v1.Namespace); ok {
				c.updates <- namespaceUpdate{name: ns.Name, labelled: hasHostNetworkLabel(ns)}
			}
		},
		UpdateFunc: func(_, obj any) {
			if ns, ok := obj.(*v1.Namespace); ok {
				c.updates <- namespaceUpdate{name: ns.Name, labelled: hasHostNetworkLabel(ns)}
			}
		},
		DeleteFunc: func(obj any) {
			if tombstone, ok := obj.(cache.DeletedFinalStateUnknown); ok {
				obj = tombstone.Obj
			}
			if ns, ok := obj.(*v1.Namespace); ok {
				c.updates <- namespaceUpdate{name: ns.Name, labelled: false}
			}
		},
	})
	return err
}

func hasHostNetworkLabel(ns *v1.Namespace) bool {
	_, ok := ns.Labels[hostNetworkLabel]
	return ok
}

func (c *hostNetworkSetController) Start(stop chan struct{}) {
	go c.run(stop)
}

func (c *hostNetworkSetController) onUpdate(update bapi.Update) {
	if key, ok := update.Key.(model.ResourceKey); ok && key.Kind == internalapi.KindNode {
		c.updates <- update.KVPair
	}
}

func (c *hostNetworkSetController) onStatusUpdate(s bapi.SyncStatus) {
	c.updates <- s
}

func (c *hostNetworkSetController) run(stop <-chan struct{}) {
	t := time.NewTicker(timer)
	defer t.Stop()
	for {
		select {
		case update := <-c.updates:
			c.handleUpdate(update)
		case <-c.syncChan:
			c.sync()
		case <-t.C:
			c.fullSyncPending = true
			c.sync()
		case <-stop:
			return
		}
	}
}

func (c *hostNetworkSetController) handleUpdate(update any) {
	switch update := update.(type) {
	case bapi.SyncStatus:
		c.syncStatus = update
		if update == bapi.InSync {
			c.fullSyncPending = true
			c.cleanupPending = true
			kick(c.syncChan)
		}
	case model.KVPair:
		name := update.Key.(model.ResourceKey).Name
		if update.Value == nil {
			delete(c.nodeCache, name)
		} else {
			c.nodeCache[name] = update.Value.(*internalapi.Node)
		}
		if c.namespaces.Len() > 0 {
			kick(c.syncChan)
		}
	case namespaceUpdate:
		if update.labelled == c.namespaces.Contains(update.name) {
			return
		}
		if update.labelled {
			c.namespaces.Add(update.name)
		} else {
			c.namespaces.Discard(update.name)
			delete(c.written, update.name)
			c.cleanupPending = true
		}
		kick(c.syncChan)
	}
}

func (c *hostNetworkSetController) sync() {
	if c.syncStatus != bapi.InSync {
		return
	}
	full := c.fullSyncPending
	c.fullSyncPending = false

	nets := c.desiredNets()
	failed := false
	for ns := range c.namespaces.All() {
		if !full && slices.Equal(c.written[ns], nets) {
			continue
		}
		if err := c.writeSet(ns, nets); err != nil {
			logrus.WithError(err).WithField("namespace", ns).Warn("Failed to update the host-network NetworkSet")
			delete(c.written, ns)
			failed = true
			continue
		}
		c.written[ns] = nets
	}
	if c.cleanupPending {
		if err := c.deleteUnlabelledSets(); err != nil {
			logrus.WithError(err).Warn("Failed to remove host-network NetworkSets from namespaces without the label")
			failed = true
		} else {
			c.cleanupPending = false
		}
	}
	if failed {
		time.AfterFunc(hostNetworkSetRetryInterval, func() { kick(c.syncChan) })
	}
}

func (c *hostNetworkSetController) desiredNets() []string {
	nets := set.New[string]()
	for _, node := range c.nodeCache {
		for _, addr := range getExpectedIPs(node) {
			ip := net.ParseIP(addr)
			if ip == nil {
				// Interface addresses may carry a prefix length.
				ip, _, _ = net.ParseCIDR(addr)
			}
			if ip == nil {
				logrus.WithFields(logrus.Fields{"node": node.Name, "address": addr}).Debug("Skipping address that isn't an IP")
				continue
			}
			if ip4 := ip.To4(); ip4 != nil {
				nets.Add(ip4.String() + "/32")
			} else {
				nets.Add(ip.String() + "/128")
			}
		}
	}
	return slices.Sorted(nets.All())
}

func hostNetworkSetLabels() map[string]string {
	return map[string]string{
		// Calico requires this label in every selector peer it converts from a Kubernetes NetworkPolicy.
		api.LabelOrchestrator: api.OrchestratorKubernetes,
		hepCreatedLabelKey:    hepCreatedLabelValue,
	}
}

// writeSet leaves alone a set with the same name that kube-controllers didn't create, so it
// never overwrites one a user made.
func (c *hostNetworkSetController) writeSet(namespace string, nets []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	current, err := c.client.NetworkSets().Get(ctx, namespace, hostNetworkSetName, options.GetOptions{})
	if err != nil {
		if _, ok := err.(cerrors.ErrorResourceDoesNotExist); !ok {
			return err
		}
		ns := &api.NetworkSet{
			ObjectMeta: metav1.ObjectMeta{
				Name:      hostNetworkSetName,
				Namespace: namespace,
				Labels:    hostNetworkSetLabels(),
			},
			Spec: api.NetworkSetSpec{Nets: nets},
		}
		if _, err := c.client.NetworkSets().Create(ctx, ns, options.SetOptions{}); err != nil {
			return err
		}
		logrus.WithFields(logrus.Fields{"namespace": namespace, "nets": len(nets)}).Info("Created host-network NetworkSet")
		return nil
	}

	if current.Labels[hepCreatedLabelKey] != hepCreatedLabelValue {
		logrus.WithField("namespace", namespace).Warnf("NetworkSet %s wasn't created by kube-controllers, not updating it", hostNetworkSetName)
		return nil
	}
	labels := maps.Clone(current.Labels)
	maps.Copy(labels, hostNetworkSetLabels())
	if slices.Equal(slices.Sorted(slices.Values(current.Spec.Nets)), nets) && maps.Equal(labels, current.Labels) {
		return nil
	}
	current.Labels = labels
	current.Spec.Nets = nets
	if _, err := c.client.NetworkSets().Update(ctx, current, options.SetOptions{}); err != nil {
		return err
	}
	logrus.WithFields(logrus.Fields{"namespace": namespace, "nets": len(nets)}).Info("Updated host-network NetworkSet")
	return nil
}

// deleteUnlabelledSets only has to handle a label that was removed: deleting a namespace
// deletes its set too.
func (c *hostNetworkSetController) deleteUnlabelledSets() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	sets, err := c.client.NetworkSets().List(ctx, options.ListOptions{})
	if err != nil {
		return err
	}
	for _, s := range sets.Items {
		if s.Name != hostNetworkSetName || s.Labels[hepCreatedLabelKey] != hepCreatedLabelValue || c.namespaces.Contains(s.Namespace) {
			continue
		}
		if _, err := c.client.NetworkSets().Delete(ctx, s.Namespace, s.Name, options.DeleteOptions{}); err != nil {
			if _, ok := err.(cerrors.ErrorResourceDoesNotExist); !ok {
				return err
			}
		}
		logrus.WithField("namespace", s.Namespace).Info("Deleted host-network NetworkSet from a namespace without the label")
	}
	return nil
}
