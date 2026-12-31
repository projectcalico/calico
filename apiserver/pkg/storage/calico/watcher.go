// Copyright (c) 2019 Tigera, Inc. All rights reserved.

package calico

import (
	"context"
	"fmt"
	"reflect"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/apiserver/pkg/storage"

	"github.com/projectcalico/calico/libcalico-go/lib/options"
	cwatch "github.com/projectcalico/calico/libcalico-go/lib/watch"
)

// watchChan implements watch.Interface.
type watchChan struct {
	resultChan chan watch.Event
	// initialEvents are sent before anything from the watcher.
	initialEvents []watch.Event
	pred          storage.SelectionPredicate
	watcher       cwatch.Interface
	ctx           context.Context
	cancel        context.CancelFunc
}

func (rs *resourceStore) watchResource(ctx context.Context, resourceVersion string,
	p storage.SelectionPredicate, name, namespace string) (watch.Interface, error) {
	return rs.watchResourceAfter(ctx, resourceVersion, p, name, namespace, nil)
}

// watchStreamingList serves a watch whose client waits to be told when it has the whole current state. The
// underlying watcher cannot say where its replay of that state ends, so the state comes from a list, followed
// by the bookmark that ends it, and the watch then starts from the version the list was read at.
func (rs *resourceStore) watchStreamingList(ctx context.Context, key string,
	p storage.SelectionPredicate, name, namespace string) (watch.Interface, error) {
	listObj := reflect.New(rs.aapiListType).Interface().(runtime.Object)
	if err := rs.List(ctx, key, storage.ListOptions{Predicate: p}, listObj); err != nil {
		return nil, err
	}
	listMeta, err := meta.ListAccessor(listObj)
	if err != nil {
		return nil, err
	}
	listResourceVersion := listMeta.GetResourceVersion()
	if listResourceVersion == "" {
		// Without a version the watch would replay the state already sent from the list.
		return nil, fmt.Errorf("listing %s for a streaming list returned no resource version", rs.resourceName)
	}
	items, err := meta.ExtractList(listObj)
	if err != nil {
		return nil, err
	}

	initialEvents := make([]watch.Event, 0, len(items)+1)
	for _, item := range items {
		// A later event for an object the client did not select is dropped, so one sent here would never be
		// removed from the client's cache.
		if matched, err := p.Matches(item); err != nil || !matched {
			continue
		}
		initialEvents = append(initialEvents, watch.Event{Type: watch.Added, Object: item})
	}
	endBookmark := reflect.New(rs.aapiType).Interface().(runtime.Object)
	bookmarkMeta, err := meta.Accessor(endBookmark)
	if err != nil {
		return nil, err
	}
	bookmarkMeta.SetResourceVersion(listResourceVersion)
	if err := storage.AnnotateInitialEventsEndBookmark(endBookmark); err != nil {
		return nil, err
	}
	initialEvents = append(initialEvents, watch.Event{Type: watch.Bookmark, Object: endBookmark})

	return rs.watchResourceAfter(ctx, listResourceVersion, p, name, namespace, initialEvents)
}

func (rs *resourceStore) watchResourceAfter(ctx context.Context, resourceVersion string,
	p storage.SelectionPredicate, name, namespace string, initialEvents []watch.Event) (watch.Interface, error) {
	opts := options.ListOptions{Name: name, Namespace: namespace, ResourceVersion: resourceVersion}
	ctx, cancel := context.WithCancel(ctx)
	lWatch, err := rs.watch(ctx, rs.client, opts)
	if err != nil {
		cancel()
		return nil, err
	}
	wc := &watchChan{
		resultChan:    make(chan watch.Event),
		initialEvents: initialEvents,
		pred:          p,
		watcher:       lWatch,
		ctx:           ctx,
		cancel:        cancel,
	}
	go wc.run()
	return wc, nil
}

func (wc *watchChan) convertEvent(ce cwatch.Event) (res *watch.Event) {
	switch ce.Type {
	case cwatch.Added:
		aapiObject := convertToAAPI(ce.Object)
		if aapiObject == nil || !wc.filter(aapiObject) {
			return nil
		}
		res = &watch.Event{
			Type:   watch.Added,
			Object: aapiObject,
		}
	case cwatch.Deleted:
		aapiObject := convertToAAPI(ce.Previous)
		if aapiObject == nil || !wc.filter(aapiObject) {
			return nil
		}
		res = &watch.Event{
			Type:   watch.Deleted,
			Object: aapiObject,
		}
	case cwatch.Modified:
		aapiObject := convertToAAPI(ce.Object)
		if aapiObject == nil {
			return nil
		}
		if wc.acceptAll() {
			res = &watch.Event{
				Type:   watch.Modified,
				Object: aapiObject,
			}
			return res
		}
		oldAapiObject := convertToAAPI(ce.Previous)
		curObjPasses := wc.filter(aapiObject)
		oldObjPasses := wc.filter(oldAapiObject)
		switch {
		case curObjPasses && oldObjPasses:
			res = &watch.Event{
				Type:   watch.Modified,
				Object: aapiObject,
			}
		case curObjPasses && !oldObjPasses:
			res = &watch.Event{
				Type:   watch.Added,
				Object: aapiObject,
			}
		case !curObjPasses && oldObjPasses:
			res = &watch.Event{
				Type:   watch.Deleted,
				Object: oldAapiObject,
			}
		}
	case cwatch.Error:
		select {
		case <-wc.ctx.Done():
			// Any error received after we have cancelled this watcher should be ignored.
			return nil
		default:
			// Fall through if we have not cancelled this watcher.
		}
		var msg string
		if ce.Error != nil {
			msg = ce.Error.Error()
		}
		res = &watch.Event{
			Type: watch.Error,
			Object: &metav1.Status{
				Reason:  metav1.StatusReasonInternalError,
				Message: msg,
			},
		}
	}
	return res
}

func (wc *watchChan) run() {
	for _, initialEvent := range wc.initialEvents {
		select {
		case wc.resultChan <- initialEvent:
		case <-wc.ctx.Done():
			close(wc.resultChan)
			return
		}
	}
	for e := range wc.watcher.ResultChan() {
		we := wc.convertEvent(e)
		if we != nil {
			wc.resultChan <- *we
			if we.Type == watch.Error {
				// We use wc.ctx to reap all goroutines. Under whatever condition, we should stop them all.
				// It's fine to double cancel.
				wc.cancel()
			}
		}
	}
	close(wc.resultChan)
}

// filter returns whether a result should be filtered in (true) or filtered out (false).
func (wc *watchChan) filter(obj runtime.Object) bool {
	matches, err := wc.pred.Matches(obj)
	return matches && err == nil
}

// acceptAll returns true if all results should be filtered in.
func (wc *watchChan) acceptAll() bool {
	return wc.pred.Empty()
}

func (wc *watchChan) Stop() {
	wc.cancel()
}

func (wc *watchChan) ResultChan() <-chan watch.Event {
	return wc.resultChan
}
