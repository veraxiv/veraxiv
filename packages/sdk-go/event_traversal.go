package veraxiv

import (
	"context"
	"errors"

	"github.com/veraxiv/veraxiv-go/contracts"
)

// WalkEvents visits current cursor history. It is not a live subscription or
// evidence verification. A callback error or cancelled context stops traversal.
func (c *Client) WalkEvents(ctx context.Context, id, cursor string, limit, maxPages int, visit func(contracts.Event) error) error {
	if _, err := validIDValue(id); err != nil {
		return err
	}
	if cursor != "" {
		if _, err := validIDValue(cursor); err != nil {
			return err
		}
	}
	if limit < 1 || limit > 100 || maxPages < 1 || maxPages > 100 || visit == nil {
		return errors.New("event page size and budget must be between 1 and 100; visitor required")
	}
	cursors := map[string]bool{}
	if cursor != "" {
		cursors[cursor] = true
	}
	events := map[string]bool{}
	tenant := ""
	invalid := func() error {
		return &Error{Code: "EVENT_PAGE_INVALID", Message: "event page changed traversal bindings or did not advance"}
	}
	for number := 0; number < maxPages; number++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		page, err := c.GetEvents(ctx, id, cursor, limit)
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		ids := map[string]bool{}
		pageTenant := tenant
		for _, event := range page.Events {
			if pageTenant == "" {
				pageTenant = event.TenantId
			}
			if event.ActionId != id || event.TenantId != pageTenant || events[event.EventId] || ids[event.EventId] {
				return invalid()
			}
			ids[event.EventId] = true
		}
		if len(page.Events) > limit || page.NextCursor != nil && (len(page.Events) == 0 || cursors[*page.NextCursor]) {
			return invalid()
		}
		tenant = pageTenant
		for eventID := range ids {
			events[eventID] = true
		}
		if page.NextCursor != nil {
			cursors[*page.NextCursor] = true
		}
		for _, event := range page.Events {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := visit(event); err != nil {
				return err
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if page.NextCursor == nil {
			return nil
		}
		cursor = *page.NextCursor
	}
	return &Error{Code: "EVENT_PAGE_LIMIT", Message: "event page budget exhausted with continuation remaining"}
}
