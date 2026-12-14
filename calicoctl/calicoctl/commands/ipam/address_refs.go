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

package ipam

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	ctrlclient "sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/projectcalico/calico/kube-controllers/pkg/controllers/loadbalancer"
	"github.com/projectcalico/calico/libcalico-go/lib/clientv3"
	"github.com/projectcalico/calico/libcalico-go/lib/ipam/accounting"
	"github.com/projectcalico/calico/libcalico-go/lib/options"
)

// addressRefs holds the live references to IP addresses that the datastore and Kubernetes record, grouped by what
// holds each address. KubeVirt VMs are not here: a VM is tied to its address only through an IPAM handle, so finding
// them needs the IPAM blocks loaded.
type addressRefs struct {
	// nodeNames lists every node, including those that hold no address.
	nodeNames []string
	nodes     []accounting.AddressRef

	// services holds Calico-managed LoadBalancer service addresses. It is empty when no Kubernetes client was given.
	services         []accounting.AddressRef
	numLoadBalancers int

	// countedAllLoadBalancers is set when the LoadBalancer controller has no configuration, so every LoadBalancer
	// service was counted as Calico-managed.
	countedAllLoadBalancers bool

	workloads []accounting.AddressRef
}

// collectAddressRefs gathers the references every node, workload endpoint and, given a Kubernetes client,
// LoadBalancer service holds. It is the one list of address holders, so ipam check and the in-use guard on release
// and show agree on what holds an address. Without a Kubernetes client, Services are skipped.
func collectAddressRefs(ctx context.Context, v3Client clientv3.Interface, k8sClient ctrlclient.Client) (*addressRefs, error) {
	refs := &addressRefs{}

	// Every node's tunnel addresses.
	nodes, err := v3Client.Nodes().List(ctx, options.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to list nodes: %w", err)
	}
	for i := range nodes.Items {
		refs.nodeNames = append(refs.nodeNames, nodes.Items[i].Name)
		nodeRefs, err := accounting.NodeAddressRefs(&nodes.Items[i])
		if err != nil {
			return nil, err
		}
		refs.nodes = append(refs.nodes, nodeRefs...)
	}

	// Service addresses need the Kubernetes API, which only some callers have.
	if k8sClient != nil {
		if err := refs.addServices(ctx, v3Client, k8sClient); err != nil {
			return nil, err
		}
	}

	// Every workload endpoint's addresses.
	weps, err := v3Client.WorkloadEndpoints().List(ctx, options.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to list workload endpoints: %w", err)
	}
	for i := range weps.Items {
		wepRefs, err := accounting.WorkloadEndpointAddressRefs(&weps.Items[i])
		if err != nil {
			return nil, err
		}
		refs.workloads = append(refs.workloads, wepRefs...)
	}
	return refs, nil
}

// addServices adds the addresses of every LoadBalancer service that Calico manages.
func (r *addressRefs) addServices(ctx context.Context, v3Client clientv3.Interface, k8sClient ctrlclient.Client) error {
	var services corev1.ServiceList
	if err := k8sClient.List(ctx, &services); err != nil {
		return fmt.Errorf("failed to list services: %w", err)
	}

	kubeControllerConfig, err := v3Client.KubeControllersConfiguration().Get(ctx, "default", options.GetOptions{})
	if err != nil {
		return err
	}

	// Without the controller's config there is no telling which services Calico manages, so count them all.
	lbConfig := kubeControllerConfig.Spec.Controllers.LoadBalancer
	r.countedAllLoadBalancers = lbConfig == nil
	for i := range services.Items {
		svc := &services.Items[i]
		if svc.Spec.Type != corev1.ServiceTypeLoadBalancer {
			continue
		}
		if lbConfig != nil && !loadbalancer.IsCalicoManagedLoadBalancer(svc, lbConfig.AssignIPs) {
			continue
		}
		r.numLoadBalancers++
		svcRefs, err := accounting.ServiceAddressRefs(svc)
		if err != nil {
			return err
		}
		r.services = append(r.services, svcRefs...)
	}
	return nil
}
