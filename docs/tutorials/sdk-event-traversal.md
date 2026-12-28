# Traverse action events with an SDK

The SDK helpers read the authenticated action-events endpoint until its current cursor end. The current endpoint is the persisted proposal-event projection, not a complete merged execution and audit timeline. Event traversal does not authorize an effect, verify a receipt, or prove that target state is current. Use the separate receipt verifier for receipt assurance.

## TypeScript

```typescript
for await (const event of client.actions.iterateEvents(actionId, {
  limit: 50,
  maxPages: 20,
  signal: abortController.signal,
})) {
  updateView(event);
}
```

## Python

```python
for event in client.actions.iter_events(
    action_id, limit=50, max_pages=20, cancel=cancel_event
):
    update_view(event)
```

## Go

```go
err := client.WalkEvents(ctx, actionID, "", 50, 20,
    func(event contracts.Event) error {
        return updateView(event)
    })
```

Import wire types from `github.com/veraxiv/veraxiv-go/contracts`.

## Rust

```rust
client.visit_events(action_id, None, 50, 20, Some(&cancel), |event| {
    update_view(event);
    Ok(())
})?;
```

Here `cancel` is `std::sync::atomic::AtomicBool`. `None` starts at the beginning.

## Bounds and failures

Page size and page budget range from 1 to 100. TypeScript and Python default both to 100; Go and Rust require explicit values. Each page is validated before events are returned: action binding, stable tenant across the traversal, unique event IDs, requested page size, and valid non-repeated continuation cursors.

A continuation remaining after the page budget produces `EVENT_PAGE_LIMIT`; previously returned complete pages remain delivered. A later page failure does not roll back earlier pages. Events can be appended while the traversal runs, so this is not a frozen snapshot. The first observed tenant is only a consistency binding, not independent identity proof.

Cancellation stops before another request or event is processed. An in-flight read retains the configured client timeout. These helpers keep no persistent subscription or cursor store. The bounded loopback protocol checks exercise client behavior; they do not qualify a live service or provider.
