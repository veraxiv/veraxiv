package veraxiv

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/veraxiv/veraxiv-go/contracts"
)

func traversalEvent(id string) map[string]any {
	return map[string]any{"schema_version": "1.0", "tenant_id": "tenant-a", "event_id": id, "action_id": "action-1", "action_version": 1, "event_type": "action.proposed", "occurred_at": "2026-10-15T00:00:00.000Z", "refs": []any{}}
}
func traversalPage(events []map[string]any, cursor string) map[string]any {
	page := map[string]any{"schema_version": "1.0", "events": events}
	if cursor != "" {
		page["next_cursor"] = cursor
	}
	return page
}
func traversalFixture(t *testing.T, pages ...map[string]any) (*Client, *atomic.Int32) {
	t.Helper()
	calls := &atomic.Int32{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		number := int(calls.Add(1)) - 1
		if r.Method != "GET" {
			t.Error("event traversal mutated")
		}
		if number == 1 && r.URL.Query().Get("cursor") != "cursor-2" {
			t.Error("cursor not followed")
		}
		if number >= len(pages) {
			number = len(pages) - 1
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(pages[number])
	}))
	t.Cleanup(server.Close)
	return testClient(t, server, nil), calls
}
func TestEventTraversalFollowsBoundedCursorAndVisitsExactlyOnce(t *testing.T) {
	client, calls := traversalFixture(t, traversalPage([]map[string]any{traversalEvent("e1")}, "cursor-2"), traversalPage([]map[string]any{traversalEvent("e2")}, ""))
	var ids []string
	if err := client.WalkEvents(context.Background(), "action-1", "", 1, 2, func(event contracts.Event) error { ids = append(ids, event.EventId); return nil }); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 || len(ids) != 2 || ids[0] != "e1" || ids[1] != "e2" {
		t.Fatal("cursor traversal changed events")
	}
}
func TestEventTraversalRejectsInvalidBoundsAndCancelledContextBeforeNetwork(t *testing.T) {
	client, calls := traversalFixture(t, traversalPage([]map[string]any{}, ""))
	visit := func(contracts.Event) error { return nil }
	for _, bounds := range [][2]int{{0, 1}, {101, 1}, {1, 0}, {1, 101}} {
		if client.WalkEvents(context.Background(), "action-1", "", bounds[0], bounds[1], visit) == nil {
			t.Fatal("invalid bounds admitted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(client.WalkEvents(ctx, "action-1", "", 1, 1, visit), context.Canceled) || calls.Load() != 0 {
		t.Fatal("cancelled traversal performed IO")
	}
}
func TestEventTraversalRejectsWholeBindingPageBeforeCallback(t *testing.T) {
	foreign := traversalEvent("e1")
	foreign["action_id"] = "foreign-action"
	mixed := traversalEvent("e2")
	mixed["tenant_id"] = "foreign-tenant"
	for index, page := range []map[string]any{traversalPage([]map[string]any{foreign}, ""), traversalPage([]map[string]any{traversalEvent("e1"), mixed}, ""), traversalPage([]map[string]any{traversalEvent("e1"), traversalEvent("e1")}, ""), traversalPage([]map[string]any{}, "cursor-2"), traversalPage([]map[string]any{traversalEvent("e1"), traversalEvent("e2")}, "")} {
		client, _ := traversalFixture(t, page)
		visited := 0
		limit := 2
		if index == 4 {
			limit = 1
		}
		err := client.WalkEvents(context.Background(), "action-1", "", limit, 2, func(contracts.Event) error { visited++; return nil })
		if err == nil || visited != 0 {
			t.Fatal("invalid page partially visited")
		}
	}
}
func TestEventTraversalRejectsCrossPageSubstitutionDuplicationAndCycle(t *testing.T) {
	foreign := traversalEvent("e2")
	foreign["tenant_id"] = "foreign-tenant"
	for _, second := range []map[string]any{traversalPage([]map[string]any{foreign}, ""), traversalPage([]map[string]any{traversalEvent("e1")}, ""), traversalPage([]map[string]any{traversalEvent("e2")}, "cursor-2")} {
		client, calls := traversalFixture(t, traversalPage([]map[string]any{traversalEvent("e1")}, "cursor-2"), second)
		visited := 0
		err := client.WalkEvents(context.Background(), "action-1", "", 1, 3, func(contracts.Event) error { visited++; return nil })
		if err == nil || visited != 1 || calls.Load() != 2 {
			t.Fatal("cross-page violation not refused")
		}
	}
}
func TestEventTraversalCallbackCancellationAndPageLimitStopWithoutPrefetch(t *testing.T) {
	for _, mode := range []string{"callback", "cancel", "budget"} {
		client, calls := traversalFixture(t, traversalPage([]map[string]any{traversalEvent("e1")}, "cursor-2"))
		ctx, cancel := context.WithCancel(context.Background())
		sentinel := errors.New("visitor stop")
		visited := 0
		err := client.WalkEvents(ctx, "action-1", "", 1, 1, func(contracts.Event) error {
			visited++
			if mode == "callback" {
				return sentinel
			}
			if mode == "cancel" {
				cancel()
			}
			return nil
		})
		cancel()
		if err == nil || visited != 1 || calls.Load() != 1 {
			t.Fatal("traversal silently completed or prefetched")
		}
		if mode == "cancel" && !errors.Is(err, context.Canceled) {
			t.Fatal("cancellation not preserved")
		}
		if mode == "budget" {
			var protocol *Error
			if !errors.As(err, &protocol) || protocol.Code != "EVENT_PAGE_LIMIT" {
				t.Fatal("budget exhaustion not explicit")
			}
		}
		if mode == "callback" && err != sentinel {
			t.Fatal("callback error changed")
		}
	}
}
