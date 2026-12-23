// Copyright (c) 2016-2019 Tigera, Inc. All rights reserved.

package calico

import (
	"context"
	"reflect"
	"testing"
	"time"

	v3 "github.com/projectcalico/api/pkg/apis/projectcalico/v3"
	aapierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/apiserver/pkg/storage"
	"k8s.io/utils/ptr"

	"github.com/projectcalico/calico/libcalico-go/lib/clientv3"
	"github.com/projectcalico/calico/libcalico-go/lib/options"
	cwatch "github.com/projectcalico/calico/libcalico-go/lib/watch"
)

func TestWatch(t *testing.T) {
	testWatch(t, false)
}

func TestWatchList(t *testing.T) {
	testWatch(t, true)
}

// It tests that
// - first occurrence of objects should notify Add event
// - update should trigger Modified event
// - update that gets filtered should trigger Deleted event
func testWatch(t *testing.T, list bool) {
	ctx, store, gnpStore := testSetup(t)
	defer func() {
		testCleanup(t, ctx, store, gnpStore)
		_, _ = store.client.NetworkPolicies().Delete(ctx, "default", "default.foo", options.DeleteOptions{})
		_, _ = store.client.NetworkPolicies().Delete(ctx, "default", "default.bar", options.DeleteOptions{})
	}()

	policyFoo := &v3.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "default.foo"}}
	policyFoo.SetCreationTimestamp(metav1.Time{Time: time.Now()})
	policyFoo.SetUID("test_uid_foo")
	policyBar := &v3.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "default.bar"}}
	policyBar.SetCreationTimestamp(metav1.Time{Time: time.Now()})
	policyBar.SetUID("test_uid_bar")

	policyBar.Spec.Selector = "my_label == \"set\""

	tests := []struct {
		pred       storage.SelectionPredicate
		watchTests []*testWatchStruct
	}{{ // create a key
		watchTests: []*testWatchStruct{
			{
				key:         "projectcalico.org/networkpolicies/default/default.foo",
				obj:         policyFoo,
				expectEvent: true,
				watchType:   watch.Added,
			},
		},
		pred: storage.Everything,
	}, { // create a key but obj gets filtered. Then update it with unfiltered obj
		watchTests: []*testWatchStruct{
			{
				key:         "projectcalico.org/networkpolicies/default/default.foo",
				obj:         policyFoo,
				expectEvent: false,
				watchType:   "",
			},
			{
				key:         "projectcalico.org/networkpolicies/default/default.bar",
				obj:         policyBar,
				expectEvent: true,
				watchType:   watch.Added,
			},
		},
		pred: storage.SelectionPredicate{
			Label: labels.Everything(),
			Field: fields.ParseSelectorOrDie("metadata.name=default.bar"),
			GetAttrs: func(obj runtime.Object) (labels.Set, fields.Set, error) {
				policy := obj.(*v3.NetworkPolicy)
				return nil, fields.Set{"metadata.name": policy.Name}, nil
			},
		},
	}}
	for i, tt := range tests {
		var w watch.Interface
		var err error
		if list {
			w, err = store.watchResource(ctx, "0", tt.pred, "", "default")
			if err != nil {
				t.Fatalf("Watch failed: %v", err)
			}
		}
		var prevObj *v3.NetworkPolicy
		for _, watchTest := range tt.watchTests {
			if !list {
				ns, name, err := NamespaceAndNameFromKey(watchTest.key, true)
				if err != nil {
					t.Fatalf("Test failed")
				}
				if list {
					name = ""
				}
				w, err = store.watchResource(ctx, "0", tt.pred, name, ns)
				if err != nil {
					t.Fatalf("Watch failed: %v", err)
				}
			}
			out := &v3.NetworkPolicy{}
			err = store.GuaranteedUpdate(ctx, watchTest.key, out, true, nil, storage.SimpleUpdate(
				func(runtime.Object) (runtime.Object, error) {
					return watchTest.obj, nil
				}), nil)
			if err != nil {
				t.Fatalf("GuaranteedUpdate failed: %v", err)
			}
			if watchTest.expectEvent {
				expectObj := out
				if watchTest.watchType == watch.Deleted {
					expectObj = prevObj
					expectObj.ResourceVersion = out.ResourceVersion
				}
				testCheckResult(t, i, watchTest.watchType, w, expectObj)
			}
			prevObj = out
			if !list {
				w.Stop()
				testCheckStop(t, i, w)
			}
		}
		if list {
			w.Stop()
			testCheckStop(t, i, w)
		}
	}
}

type testWatchStruct struct {
	key         string
	obj         *v3.NetworkPolicy
	expectEvent bool
	watchType   watch.EventType
}

func testCheckEventType(t *testing.T, expectEventType watch.EventType, w watch.Interface) {
	select {
	case res := <-w.ResultChan():
		if res.Type != expectEventType {
			t.Errorf("event type want=%v, get=%v", expectEventType, res.Type)
		}
	case <-time.After(wait.ForeverTestTimeout):
		t.Errorf("time out after waiting %v on ResultChan", wait.ForeverTestTimeout)
	}
}

func testCheckResult(t *testing.T, i int, expectEventType watch.EventType, w watch.Interface, expectObj *v3.NetworkPolicy) {
	select {
	case res := <-w.ResultChan():
		if res.Type != expectEventType {
			t.Errorf("#%d: event type want=%v, get=%v", i, expectEventType, res.Type)
			return
		}
		if !reflect.DeepEqual(expectObj, res.Object) {
			t.Errorf("#%d: obj want=\n%#v\nget=\n%#v", i, expectObj, res.Object)
		}
	case <-time.After(wait.ForeverTestTimeout):
		t.Errorf("#%d: time out after waiting %v on ResultChan", i, wait.ForeverTestTimeout)
	}
}

func testCheckStop(t *testing.T, i int, w watch.Interface) {
	select {
	case e, ok := <-w.ResultChan():
		if ok {
			var obj string
			switch e.Object.(type) {
			case *v3.NetworkPolicy:
				obj = e.Object.(*v3.NetworkPolicy).Name
			case *metav1.Status:
				obj = e.Object.(*metav1.Status).Message
			}
			t.Errorf("#%d: ResultChan should have been closed. Event: %s. Object: %s", i, e.Type, obj)
		}
	case <-time.After(wait.ForeverTestTimeout):
		t.Errorf("#%d: time out after waiting 1s on ResultChan", i)
	}
}

func TestValidateInitialEvents(t *testing.T) {
	testCases := []struct {
		name                string
		sendInitialEvents   *bool
		resourceVersion     string
		allowBookmarks      bool
		expectInvalid       bool
		expectStreamingList bool
	}{
		{name: "initial events unset"},
		{name: "initial events unset, bookmarks allowed", allowBookmarks: true},
		{name: "initial events unset, resource version set", resourceVersion: "12345", allowBookmarks: true},
		{name: "defaulted watch, no resource version", sendInitialEvents: ptr.To(true)},
		{name: "defaulted watch, resource version 0", sendInitialEvents: ptr.To(true), resourceVersion: "0"},
		{name: "streaming list, no resource version", sendInitialEvents: ptr.To(true), allowBookmarks: true, expectStreamingList: true},
		{name: "streaming list, resource version 0", sendInitialEvents: ptr.To(true), resourceVersion: "0", allowBookmarks: true, expectStreamingList: true},
		{name: "initial events from a resource version", sendInitialEvents: ptr.To(true), resourceVersion: "12345", expectInvalid: true},
		{name: "streaming list from a resource version", sendInitialEvents: ptr.To(true), resourceVersion: "12345", allowBookmarks: true, expectInvalid: true},
		{name: "initial events turned off, no resource version", sendInitialEvents: ptr.To(false), expectInvalid: true},
		{name: "initial events turned off, resource version 0", sendInitialEvents: ptr.To(false), resourceVersion: "0", expectInvalid: true},
		{name: "initial events turned off, resource version set", sendInitialEvents: ptr.To(false), resourceVersion: "12345", expectInvalid: true},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			opts := storage.ListOptions{
				SendInitialEvents: testCase.sendInitialEvents,
				ResourceVersion:   testCase.resourceVersion,
				Predicate:         storage.SelectionPredicate{AllowWatchBookmarks: testCase.allowBookmarks},
			}
			err := validateInitialEvents(opts)
			if testCase.expectInvalid && !aapierrors.IsInvalid(err) {
				t.Fatalf("expected an Invalid error, got %v", err)
			}
			if !testCase.expectInvalid && err != nil {
				t.Fatalf("expected the watch to be allowed, got %v", err)
			}
			if streamingList := isStreamingList(opts); streamingList != testCase.expectStreamingList {
				t.Fatalf("expected isStreamingList to be %v, got %v", testCase.expectStreamingList, streamingList)
			}
		})
	}
}

// fakeCalicoWatcher stands in for the datastore watch, so a test controls what follows the initial state.
type fakeCalicoWatcher struct {
	results chan cwatch.Event
}

func (fakeWatcher *fakeCalicoWatcher) Stop() {}

func (fakeWatcher *fakeCalicoWatcher) ResultChan() <-chan cwatch.Event {
	return fakeWatcher.results
}

// newStreamingListStore returns a store that lists the given filters at the given resource version, without a
// datastore. watchOpts receives the options every watch is opened with.
func newStreamingListStore(listResourceVersion string, filterNames []string, fakeWatcher *fakeCalicoWatcher, watchOpts chan options.ListOptions) *resourceStore {
	return &resourceStore{
		aapiType:     reflect.TypeFor[v3.BGPFilter](),
		aapiListType: reflect.TypeFor[v3.BGPFilterList](),
		resourceName: "BGPFilter",
		converter:    BGPFilterConverter{},
		list: func(context.Context, clientv3.Interface, clientOpts) (resourceListObject, error) {
			filterList := &v3.BGPFilterList{ListMeta: metav1.ListMeta{ResourceVersion: listResourceVersion}}
			for _, filterName := range filterNames {
				filterList.Items = append(filterList.Items, v3.BGPFilter{ObjectMeta: metav1.ObjectMeta{Name: filterName}})
			}
			return filterList, nil
		},
		watch: func(_ context.Context, _ clientv3.Interface, opts clientOpts) (cwatch.Interface, error) {
			watchOpts <- opts.(options.ListOptions)
			return fakeWatcher, nil
		},
	}
}

func streamingListOptions() storage.ListOptions {
	return storage.ListOptions{
		SendInitialEvents: ptr.To(true),
		Predicate:         storage.SelectionPredicate{Label: labels.Everything(), Field: fields.Everything(), AllowWatchBookmarks: true},
	}
}

func nextEvent(t *testing.T, watcher watch.Interface) watch.Event {
	t.Helper()
	select {
	case event, open := <-watcher.ResultChan():
		if !open {
			t.Fatal("the watch closed before the expected event")
		}
		return event
	case <-time.After(wait.ForeverTestTimeout):
		t.Fatal("timed out waiting for a watch event")
	}
	return watch.Event{}
}

func TestStreamingListSendsStateThenBookmarkThenWatches(t *testing.T) {
	watchFuncs := map[string]func(*resourceStore) func(context.Context, string, storage.ListOptions) (watch.Interface, error){
		"Watch": func(store *resourceStore) func(context.Context, string, storage.ListOptions) (watch.Interface, error) {
			return store.Watch
		},
		"WatchList": func(store *resourceStore) func(context.Context, string, storage.ListOptions) (watch.Interface, error) {
			return store.WatchList
		},
	}
	for name, watchFunc := range watchFuncs {
		t.Run(name, func(t *testing.T) {
			fakeWatcher := &fakeCalicoWatcher{results: make(chan cwatch.Event, 1)}
			watchOpts := make(chan options.ListOptions, 1)
			store := newStreamingListStore("42", []string{"filter-a", "filter-b"}, fakeWatcher, watchOpts)

			watcher, err := watchFunc(store)(context.Background(), "projectcalico.org/bgpfilters", streamingListOptions())
			if err != nil {
				t.Fatalf("streaming list failed: %v", err)
			}
			defer watcher.Stop()

			// The watch must pick up where the list left off, or changes in between are lost or replayed.
			if openedWith := <-watchOpts; openedWith.ResourceVersion != "42" {
				t.Fatalf("expected the watch to start at the list's resource version 42, got %q", openedWith.ResourceVersion)
			}

			for _, expectedName := range []string{"filter-a", "filter-b"} {
				event := nextEvent(t, watcher)
				if event.Type != watch.Added || event.Object.(*v3.BGPFilter).Name != expectedName {
					t.Fatalf("expected ADDED for %s, got %s %v", expectedName, event.Type, event.Object)
				}
			}

			bookmark := nextEvent(t, watcher)
			if bookmark.Type != watch.Bookmark {
				t.Fatalf("expected the end-of-list BOOKMARK, got %s %v", bookmark.Type, bookmark.Object)
			}
			bookmarkFilter := bookmark.Object.(*v3.BGPFilter)
			if bookmarkFilter.ResourceVersion != "42" {
				t.Fatalf("expected the bookmark at resource version 42, got %q", bookmarkFilter.ResourceVersion)
			}
			if hasEndAnnotation, err := storage.HasInitialEventsEndBookmarkAnnotation(bookmarkFilter); err != nil || !hasEndAnnotation {
				t.Fatalf("expected the bookmark to mark the end of the initial events, annotations %v, err %v", bookmarkFilter.Annotations, err)
			}

			fakeWatcher.results <- cwatch.Event{Type: cwatch.Added, Object: &v3.BGPFilter{ObjectMeta: metav1.ObjectMeta{Name: "filter-c"}}}
			laterEvent := nextEvent(t, watcher)
			if laterEvent.Type != watch.Added || laterEvent.Object.(*v3.BGPFilter).Name != "filter-c" {
				t.Fatalf("expected ADDED for filter-c after the bookmark, got %s %v", laterEvent.Type, laterEvent.Object)
			}
		})
	}
}

// unfilteredListConverter lists every object whatever the selector, so a test can tell the streaming list's own
// filtering apart from the converter's.
type unfilteredListConverter struct {
	BGPFilterConverter
}

func (unfilteredListConverter) convertToAAPIList(libcalicoListObject resourceListObject, aapiListObj runtime.Object, _ storage.SelectionPredicate) {
	sourceList := libcalicoListObject.(*v3.BGPFilterList)
	targetList := aapiListObj.(*v3.BGPFilterList)
	targetList.ListMeta = sourceList.ListMeta
	targetList.Items = append(targetList.Items, sourceList.Items...)
}

func TestStreamingListAppliesSelectorToInitialEvents(t *testing.T) {
	fakeWatcher := &fakeCalicoWatcher{results: make(chan cwatch.Event, 1)}
	store := newStreamingListStore("42", nil, fakeWatcher, make(chan options.ListOptions, 1))
	store.converter = unfilteredListConverter{}
	store.list = func(context.Context, clientv3.Interface, clientOpts) (resourceListObject, error) {
		return &v3.BGPFilterList{
			ListMeta: metav1.ListMeta{ResourceVersion: "42"},
			Items: []v3.BGPFilter{
				{ObjectMeta: metav1.ObjectMeta{Name: "filter-selected", Labels: map[string]string{"app": "foo"}}},
				{ObjectMeta: metav1.ObjectMeta{Name: "filter-other", Labels: map[string]string{"app": "bar"}}},
			},
		}, nil
	}

	opts := streamingListOptions()
	opts.Predicate.Label = labels.SelectorFromSet(labels.Set{"app": "foo"})
	opts.Predicate.GetAttrs = func(obj runtime.Object) (labels.Set, fields.Set, error) {
		return labels.Set(obj.(*v3.BGPFilter).Labels), nil, nil
	}

	watcher, err := store.WatchList(context.Background(), "projectcalico.org/bgpfilters", opts)
	if err != nil {
		t.Fatalf("streaming list failed: %v", err)
	}
	defer watcher.Stop()

	selected := nextEvent(t, watcher)
	if selected.Type != watch.Added || selected.Object.(*v3.BGPFilter).Name != "filter-selected" {
		t.Fatalf("expected ADDED for filter-selected, got %s %v", selected.Type, selected.Object)
	}
	// Nothing would ever delete an unselected object from the client's cache, so it must not be sent at all.
	if afterSelected := nextEvent(t, watcher); afterSelected.Type != watch.Bookmark {
		t.Fatalf("expected the end-of-list BOOKMARK right after the selected object, got %s %v", afterSelected.Type, afterSelected.Object)
	}
}

func TestStreamingListOfNothingStillSendsBookmark(t *testing.T) {
	fakeWatcher := &fakeCalicoWatcher{results: make(chan cwatch.Event)}
	store := newStreamingListStore("7", nil, fakeWatcher, make(chan options.ListOptions, 1))

	watcher, err := store.WatchList(context.Background(), "projectcalico.org/bgpfilters", streamingListOptions())
	if err != nil {
		t.Fatalf("streaming list failed: %v", err)
	}
	defer watcher.Stop()

	if bookmark := nextEvent(t, watcher); bookmark.Type != watch.Bookmark {
		t.Fatalf("expected only the end-of-list BOOKMARK, got %s %v", bookmark.Type, bookmark.Object)
	}
}

func TestStreamingListWithoutListVersionFails(t *testing.T) {
	watchOpts := make(chan options.ListOptions, 1)
	store := newStreamingListStore("", []string{"filter-a"}, &fakeCalicoWatcher{results: make(chan cwatch.Event)}, watchOpts)

	watcher, err := store.WatchList(context.Background(), "projectcalico.org/bgpfilters", streamingListOptions())
	if err == nil {
		watcher.Stop()
		t.Fatal("expected an error when the list has no resource version to watch from")
	}
	if len(watchOpts) != 0 {
		t.Fatal("expected no watch to be opened")
	}
}

func TestStreamingListStopsDuringInitialEvents(t *testing.T) {
	fakeWatcher := &fakeCalicoWatcher{results: make(chan cwatch.Event)}
	store := newStreamingListStore("42", []string{"filter-a", "filter-b"}, fakeWatcher, make(chan options.ListOptions, 1))

	watcher, err := store.WatchList(context.Background(), "projectcalico.org/bgpfilters", streamingListOptions())
	if err != nil {
		t.Fatalf("streaming list failed: %v", err)
	}
	nextEvent(t, watcher)
	watcher.Stop()

	// A client that leaves mid-list must not strand the sender on events nobody reads.
	deadline := time.After(wait.ForeverTestTimeout)
	for {
		select {
		case _, open := <-watcher.ResultChan():
			if !open {
				return
			}
		case <-deadline:
			t.Fatal("the watch did not close after Stop during the initial events")
		}
	}
}
